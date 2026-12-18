// Vault: per-user field encryption, so data that leaves by another door (a DB dump, a leaked backup, a replica
// credential, an admin console) is ciphertext.
//
//   KEK (per deployment, versioned)  wraps  DEK (per user, stored wrapped)  encrypts  fields (AES-256-GCM)
//
// - Every value is bound to its owner, field, and record id (GCM additional data): a value copied into another row,
//   column, or user's record does not open.
// - A vault scoped to one user (vault.for(sub), and the vault a broker op receives) holds only that user's key, so a
//   broker query that returns someone else's row yields an error, not their data.
// - Deleting a user's wrapped DEK (forget) makes their data unreadable everywhere, backups included.
// - Blind indexes (HMAC) allow equality lookups without storing the value. They reveal which rows share a value.
//
// Where the keys live:
// - Key server (production): startKeyServer() runs in a separate process or container and holds the KEKs, the index
//   key, and every unwrapped DEK. The app sends values to be sealed or opened and never sees a key, so an attacker who
//   takes over the app process finds no key in it, and loses access once evicted. The key server also caps how many
//   distinct users' values it handles per minute and raises vault_rate_limited, so a takeover cannot drain every
//   user's data at once.
// - Local keys (development, or production with unsafeLocal: true): the same code runs inside the app process.
//
// Only Node's built-in primitives are used: AES-256-GCM, HKDF-SHA256, HMAC-SHA256.
import net from 'node:net';
import { createCipheriv, createDecipheriv, createHmac, hkdfSync, randomBytes } from 'node:crypto';
import { rmSync, chmodSync } from 'node:fs';
import { positiveInt } from './ratelimit.js';
import { safeEqual } from './crypto.js';
import { writeFrame, onFrames } from './isolation/remote.js';

const VAULT_KEYS = new Set(['keys', 'indexKey', 'fields', 'remote', 'store', 'cache', 'onEvent', 'env', 'unsafeLocal']);
const SERVER_KEYS = new Set(['socketPath', 'token', 'keys', 'indexKey', 'fields', 'limits', 'cache', 'onEvent', 'logger']);
const REMOTE_KEYS = new Set(['socketPath', 'token', 'timeoutMs']);
const FIELD_KEYS = new Set(['index', 'normalize', 'pad']);
const CACHE_KEYS = new Set(['max', 'ttlMs']);
const LIMIT_KEYS = new Set(['usersPerMinute', 'opsPerUserPerMinute', 'indexPerMinute']);
const NORMALIZERS = {
  trim: (v) => String(v).trim(),
  lowercase: (v) => String(v).toLowerCase(),
  email: (v) => String(v).trim().toLowerCase(),
};
const KEY_ID = /^[A-Za-z0-9_-]{1,32}$/;
const FIELD_NAME = /^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*){0,3}$/;
const ENVELOPE = /^lv1\.([A-Za-z0-9_-]{16})\.([A-Za-z0-9_-]{22,})$/;
const WRAPPED = /^ldk1\.([A-Za-z0-9_-]{1,32})\.([A-Za-z0-9_-]{16})\.([A-Za-z0-9_-]{64})$/;
const MAX_ID = 256;
const MAX_VALUE = 1024 * 1024;
const OPEN_FAILURES = new Set(['malformed', 'open_failed', 'no_key', 'malformed_key', 'unknown_kek', 'key_unwrap_failed']);

export class VaultError extends Error {
  constructor(reason, { status = 500, detail } = {}) {
    super(`vault: ${detail ?? reason}`);
    this.reason = reason;
    this.status = status;
  }
}

/** A new random 32-byte key, base64. For KEKs, the index key, and the key server token. */
export function generateVaultKey() {
  return randomBytes(32).toString('base64');
}

/** In-memory wrapped-key store, for tests and development. Production stores wrapped user keys in the app's database. */
export function memoryKeyStore() {
  const m = new Map();
  return {
    get: async (sub) => m.get(sub) ?? null,
    create: async (sub, wrapped) => {
      if (!m.has(sub)) m.set(sub, wrapped);
      return m.get(sub);
    },
    replace: async (sub, wrapped) => void m.set(sub, wrapped),
    delete: async (sub) => void m.delete(sub),
    entries: () => [...m.entries()],
  };
}

function toKey(value, what) {
  const buf = Buffer.isBuffer(value) ? Buffer.from(value) : typeof value === 'string' ? Buffer.from(value, 'base64') : null;
  if (!buf || buf.length !== 32) throw new TypeError(`[lootless] ${what} must be 32 bytes (a Buffer, or base64; see generateVaultKey())`);
  return buf;
}

function checkKeys(options, allowed, what) {
  if (!options || typeof options !== 'object') throw new TypeError(`[lootless] ${what}: options are required`);
  for (const k of Object.keys(options)) if (!allowed.has(k)) throw new Error(`[lootless] unknown ${what} option "${k}"`);
}

const b64 = (buf) => buf.toString('base64url');
const unb64 = (s) => Buffer.from(s, 'base64url');

function gcmSeal(key, plaintext, aad) {
  const nonce = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', key, nonce);
  c.setAAD(aad);
  return { nonce, body: Buffer.concat([c.update(plaintext), c.final(), c.getAuthTag()]) };
}

function gcmOpen(key, nonce, body, aad) {
  if (nonce.length !== 12 || body.length < 16) throw new Error('malformed');
  const d = createDecipheriv('aes-256-gcm', key, nonce);
  d.setAAD(aad);
  d.setAuthTag(body.subarray(body.length - 16));
  return Buffer.concat([d.update(body.subarray(0, body.length - 16)), d.final()]);
}

// Unambiguous encoding of the bound context (JSON arrays cannot collide the way joined strings can).
const fieldAad = (sub, field, recordId) => Buffer.from(JSON.stringify(['lootless:field:v1', sub, field, recordId]));
const dekAad = (kid, sub) => Buffer.from(JSON.stringify(['lootless:dek:v1', kid, sub]));

function idOf(value, what) {
  if ((typeof value !== 'string' && typeof value !== 'number') || String(value).length === 0 || String(value).length > MAX_ID) {
    throw new TypeError(`[lootless] vault: ${what} must be a non-empty string or number${what === 'record id' ? ' (generate ids before inserting)' : ''}`);
  }
  return String(value);
}

// ───────── Key core: the only code that touches keys (in the key server, or in the app with local keys) ─────────

class KeyCore {
  #keks = new Map();
  #current;
  #fields = new Map();
  #cache = new Map();
  #cacheMax;
  #cacheTtl;

  constructor({ keys, indexKey, fields, cache = {} }) {
    if (!Array.isArray(keys) || keys.length === 0) throw new TypeError('[lootless] vault keys must be a non-empty array of { id, key }, current key first');
    for (const k of keys) {
      if (!k || typeof k.id !== 'string' || !KEY_ID.test(k.id)) throw new TypeError('[lootless] vault keys: each id must match [A-Za-z0-9_-]{1,32}');
      if (this.#keks.has(k.id)) throw new Error(`[lootless] vault keys: duplicate id "${k.id}"`);
      this.#keks.set(k.id, toKey(k.key, `vault key "${k.id}"`));
    }
    this.#current = keys[0].id;
    if (!fields || typeof fields !== 'object') throw new TypeError('[lootless] vault fields must declare every encrypted field');
    let needsIndex = false;
    for (const [name, def] of Object.entries(fields)) {
      if (!FIELD_NAME.test(name)) throw new Error(`[lootless] vault: invalid field name "${name}" (use table.column)`);
      const d = def ?? {};
      for (const k of Object.keys(d)) if (!FIELD_KEYS.has(k)) throw new Error(`[lootless] vault field ${name}: unknown option "${k}"`);
      if (d.index !== undefined && typeof d.index !== 'boolean') throw new TypeError(`[lootless] vault field ${name}: index must be a boolean`);
      const normalize = typeof d.normalize === 'string' ? NORMALIZERS[d.normalize] : d.normalize;
      if (d.normalize !== undefined && typeof normalize !== 'function') {
        throw new TypeError(`[lootless] vault field ${name}: normalize must be a function or one of ${Object.keys(NORMALIZERS).join(', ')}`);
      }
      const pad = d.pad === undefined ? 0 : positiveInt(`vault field ${name} pad`, d.pad);
      needsIndex ||= d.index === true;
      this.#fields.set(name, { index: d.index === true, normalize: normalize ?? ((v) => String(v)), pad, indexKey: null });
    }
    if (needsIndex) {
      const ik = toKey(indexKey, 'vault indexKey');
      for (const [name, f] of this.#fields) {
        if (f.index) f.indexKey = Buffer.from(hkdfSync('sha256', ik, Buffer.alloc(0), `lootless:index:v1:${name}`, 32));
      }
    } else if (indexKey !== undefined) toKey(indexKey, 'vault indexKey');
    for (const k of Object.keys(cache)) if (!CACHE_KEYS.has(k)) throw new Error(`[lootless] unknown vault cache option "${k}"`);
    this.#cacheMax = positiveInt('vault cache.max', cache.max ?? 10_000);
    this.#cacheTtl = positiveInt('vault cache.ttlMs', cache.ttlMs ?? 5 * 60_000);
  }

  #field(name) {
    const f = typeof name === 'string' ? this.#fields.get(name) : undefined;
    if (!f) throw new VaultError('undeclared_field', { detail: `undeclared field "${String(name).slice(0, 64)}" (declare it in fields)` });
    return f;
  }

  newKey(sub) {
    const dek = randomBytes(32);
    const wrapped = this.#wrap(sub, dek);
    dek.fill(0);
    return wrapped;
  }

  seal(sub, wrapped, field, recordId, value) {
    const f = this.#field(field);
    let plain = Buffer.from(JSON.stringify(value));
    if (plain.length > MAX_VALUE) throw new VaultError('too_large', { status: 413 });
    // Pad to a multiple of `pad` bytes so ciphertext length reveals only a bucket. Trailing spaces are valid JSON.
    if (f.pad) plain = Buffer.concat([plain, Buffer.alloc(Math.ceil((plain.length + 1) / f.pad) * f.pad - plain.length, ' ')]);
    const { dek, rewrapped, from } = this.#dek(sub, wrapped);
    const { nonce, body } = gcmSeal(dek, plain, fieldAad(sub, field, recordId));
    return { envelope: `lv1.${b64(nonce)}.${b64(body)}`, rewrapped, from };
  }

  open(sub, wrapped, field, recordId, envelope) {
    this.#field(field);
    const m = typeof envelope === 'string' ? ENVELOPE.exec(envelope) : null;
    if (!m) throw new VaultError('malformed');
    const { dek, rewrapped, from } = this.#dek(sub, wrapped);
    let plain;
    try {
      plain = gcmOpen(dek, unb64(m[1]), unb64(m[2]), fieldAad(sub, field, recordId));
    } catch {
      throw new VaultError('open_failed'); // wrong owner, row, or column, or tampered: indistinguishable on purpose
    }
    return { value: JSON.parse(plain.toString('utf8')), rewrapped, from };
  }

  /** { rewrapped, from } when the user's key was wrapped by an older KEK, else {} */
  rewrap(sub, wrapped) {
    const { rewrapped, from } = this.#dek(sub, wrapped);
    return { rewrapped, from };
  }

  index(field, value) {
    const f = this.#field(field);
    if (!f.index) throw new VaultError('not_indexed', { detail: `field ${field} is not declared with index: true` });
    return b64(createHmac('sha256', f.indexKey).update(String(f.normalize(value))).digest().subarray(0, 16));
  }

  forget(sub) {
    this.#cache.delete(sub);
  }

  #dek(sub, wrapped) {
    const hit = this.#cache.get(sub);
    if (hit && hit.wrapped === wrapped && hit.until > Date.now()) {
      this.#cache.delete(sub); // refresh LRU position
      this.#cache.set(sub, hit);
      return { dek: hit.dek };
    }
    const m = typeof wrapped === 'string' ? WRAPPED.exec(wrapped) : null;
    if (!m) throw new VaultError('malformed_key');
    const kek = this.#keks.get(m[1]);
    if (!kek) throw new VaultError('unknown_kek');
    let dek;
    try {
      dek = gcmOpen(kek, unb64(m[2]), unb64(m[3]), dekAad(m[1], sub));
    } catch {
      throw new VaultError('key_unwrap_failed'); // a wrapped key copied from another user, or tampered
    }
    // Lazy rotation: hand back the key wrapped under the current KEK, for the store
    const rewrapped = m[1] === this.#current ? undefined : this.#wrap(sub, dek);
    this.#cache.delete(sub);
    this.#cache.set(sub, { wrapped: rewrapped ?? wrapped, dek, until: Date.now() + this.#cacheTtl });
    while (this.#cache.size > this.#cacheMax) this.#cache.delete(this.#cache.keys().next().value);
    return { dek, rewrapped, from: rewrapped ? m[1] : undefined };
  }

  #wrap(sub, dek) {
    const kid = this.#current;
    const { nonce, body } = gcmSeal(this.#keks.get(kid), dek, dekAad(kid, sub));
    return `ldk1.${kid}.${b64(nonce)}.${b64(body)}`;
  }

  get current() {
    return this.#current;
  }
}

/** The same interface as the key server client, run in this process. */
function localBackend(core) {
  return {
    call: async (op, a) => {
      switch (op) {
        case 'newKey': return { wrapped: core.newKey(a.sub) };
        case 'seal': return core.seal(a.sub, a.wrapped, a.field, a.recordId, a.value);
        case 'open': return core.open(a.sub, a.wrapped, a.field, a.recordId, a.envelope);
        case 'rewrap': return core.rewrap(a.sub, a.wrapped);
        case 'index': return { index: core.index(a.field, a.value) };
        case 'forget':
          core.forget(a.sub);
          return {};
        default: throw new VaultError('unknown_op');
      }
    },
    close: async () => {},
  };
}

// ───────── Key server ─────────

const HELLO = 'lootless:keyd:v1';
const proof = (token, role, nonce) => createHmac('sha256', token).update(`${HELLO}:${role}:${nonce}`).digest('base64url');

/** Fixed one-minute windows: distinct users, operations per user, and index lookups. */
class Limits {
  #o;
  #window = 0;
  #users = new Map();
  #index = 0;
  #warned = new Set();
  #onEvent;

  constructor(limits, onEvent) {
    for (const k of Object.keys(limits)) if (!LIMIT_KEYS.has(k)) throw new Error(`[lootless] unknown key server limits option "${k}"`);
    this.#o = {
      usersPerMinute: positiveInt('limits.usersPerMinute', limits.usersPerMinute ?? 1_000),
      opsPerUserPerMinute: positiveInt('limits.opsPerUserPerMinute', limits.opsPerUserPerMinute ?? 1_000),
      indexPerMinute: positiveInt('limits.indexPerMinute', limits.indexPerMinute ?? 6_000),
    };
    this.#onEvent = onEvent;
  }

  #roll() {
    const now = Date.now();
    if (now - this.#window >= 60_000) {
      this.#window = now;
      this.#users.clear();
      this.#index = 0;
      this.#warned.clear();
    }
  }

  #refuse(kind, sub) {
    if (!this.#warned.has(kind + (sub ?? ''))) {
      this.#warned.add(kind + (sub ?? ''));
      this.#onEvent({ type: 'vault_rate_limited', kind, ...(sub === undefined ? {} : { sub }) });
    }
    return new VaultError('rate_limited', { status: 503 });
  }

  user(sub) {
    this.#roll();
    const n = this.#users.get(sub);
    if (n === undefined && this.#users.size >= this.#o.usersPerMinute) throw this.#refuse('users');
    if ((n ?? 0) >= this.#o.opsPerUserPerMinute) throw this.#refuse('user', sub);
    this.#users.set(sub, (n ?? 0) + 1);
  }

  index() {
    this.#roll();
    if (this.#index >= this.#o.indexPerMinute) throw this.#refuse('index');
    this.#index++;
  }
}

const str = (v, max) => typeof v === 'string' && v.length > 0 && v.length <= max;

/**
 * Run the key server: a separate process (ideally its own container) that holds every key. See bin/lootless-keyd.js.
 *
 *   await startKeyServer({ socketPath: '/run/lootless/keyd.sock', token, keys: [{ id: 'k1', key }], indexKey, fields })
 */
export async function startKeyServer(options) {
  checkKeys(options, SERVER_KEYS, 'key server');
  const { socketPath, logger = console } = options;
  if (!str(socketPath, 1024)) throw new TypeError('[lootless] key server: socketPath is required');
  const token = toKey(options.token, 'key server token');
  const onEvent = options.onEvent ?? ((e) => logger.warn?.(`[lootless] keyd ${JSON.stringify(e)}`));
  const core = new KeyCore({ keys: options.keys, indexKey: options.indexKey, fields: options.fields, cache: options.cache });
  const limits = new Limits(options.limits ?? {}, onEvent);

  const handle = (m) => {
    const sub = m.sub === undefined ? undefined : idOf(m.sub, 'user id');
    switch (m.op) {
      case 'newKey': limits.user(sub); return { wrapped: core.newKey(sub) };
      case 'seal': limits.user(sub); return core.seal(sub, m.wrapped, m.field, idOf(m.recordId, 'record id'), m.value);
      case 'open': limits.user(sub); return core.open(sub, m.wrapped, m.field, idOf(m.recordId, 'record id'), m.envelope);
      case 'rewrap': limits.user(sub); return core.rewrap(sub, m.wrapped);
      case 'index': limits.index(); return { index: core.index(m.field, m.value) };
      case 'forget': core.forget(sub); return {};
      case 'current': return { current: core.current };
      default: throw new VaultError('unknown_op');
    }
  };

  const sockets = new Set();
  const server = net.createServer((socket) => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
    const nonce = randomBytes(16).toString('base64url');
    let authed = false;
    const timer = setTimeout(() => socket.destroy(), 5_000);
    socket.on('error', () => {});
    socket.on('close', () => clearTimeout(timer));
    writeFrame(socket, { t: 'hello', nonce });
    onFrames(socket, (m) => {
      if (!authed) {
        // The client proves it holds the token; then the server proves it too, so a process that grabbed the
        // socket path cannot pose as the key server and collect values.
        if (m?.t !== 'auth' || !str(m.mac, 64) || !str(m.nonce, 64) || !safeEqual(m.mac, proof(token, 'client', nonce))) {
          onEvent({ type: 'vault_keyd_auth_failed' });
          return socket.destroy();
        }
        authed = true;
        clearTimeout(timer);
        return writeFrame(socket, { t: 'ok', mac: proof(token, 'server', m.nonce) });
      }
      if (!m || typeof m !== 'object' || !Number.isSafeInteger(m.id)) return socket.destroy();
      let reply;
      try {
        reply = { id: m.id, ok: true, ...handle(m) };
      } catch (e) {
        if (e instanceof VaultError) {
          if (OPEN_FAILURES.has(e.reason)) onEvent({ type: 'vault_open_failed', reason: e.reason, sub: m.sub, field: m.field });
          reply = { id: m.id, ok: false, reason: e.reason, status: e.status, detail: e.message.slice(7) };
        } else reply = { id: m.id, ok: false, reason: 'bad_request', status: 400, detail: String(e?.message ?? e).slice(0, 200) };
      }
      writeFrame(socket, reply);
    });
  });

  await new Promise((resolve, reject) => {
    if (process.platform !== 'win32') rmSync(socketPath, { force: true });
    server.once('error', reject);
    server.listen(socketPath, () => {
      if (process.platform !== 'win32') chmodSync(socketPath, 0o600);
      resolve();
    });
  });
  logger.info?.(`[lootless] key server listening on ${socketPath}`);
  return {
    close: () => new Promise((r) => {
      server.close(() => r());
      for (const s of sockets) s.destroy();
    }),
  };
}

/** App side of the key server: one authenticated connection, requests matched by id, reconnects on demand. */
function remoteBackend(options) {
  checkKeys(options, REMOTE_KEYS, 'vault.remote');
  if (!str(options.socketPath, 1024)) throw new TypeError('[lootless] vault.remote.socketPath is required');
  const token = toKey(options.token, 'vault.remote.token');
  const timeoutMs = positiveInt('vault.remote.timeoutMs', options.timeoutMs ?? 5_000);
  let conn = null;
  let seq = 0;
  let closed = false;
  const pending = new Map();

  const connect = () => new Promise((resolve, reject) => {
    const socket = net.createConnection(options.socketPath);
    const myNonce = randomBytes(16).toString('base64url');
    let ready = false;
    const fail = (reason) => {
      socket.destroy();
      reject(new VaultError(reason, { status: 503 }));
    };
    const timer = setTimeout(() => fail('keyd_unavailable'), timeoutMs);
    socket.on('error', () => {});
    socket.on('close', () => {
      clearTimeout(timer);
      if (!ready) fail('keyd_unavailable');
      if (conn?.socket === socket) conn = null;
      for (const [id, p] of pending) {
        if (p.socket !== socket) continue;
        pending.delete(id);
        clearTimeout(p.timer);
        p.reject(new VaultError('keyd_unavailable', { status: 503 }));
      }
    });
    onFrames(socket, (m) => {
      if (!ready) {
        if (m?.t === 'hello' && str(m.nonce, 64)) return writeFrame(socket, { t: 'auth', mac: proof(token, 'client', m.nonce), nonce: myNonce });
        if (m?.t === 'ok' && str(m.mac, 64) && safeEqual(m.mac, proof(token, 'server', myNonce))) {
          ready = true;
          clearTimeout(timer);
          return resolve({ socket });
        }
        return fail('keyd_auth_failed');
      }
      const p = pending.get(m?.id);
      if (!p) return;
      pending.delete(m.id);
      clearTimeout(p.timer);
      if (m.ok === true) p.resolve(m);
      else p.reject(new VaultError(String(m.reason ?? 'error'), { status: m.status === 503 || m.status === 413 || m.status === 400 ? m.status : 500, detail: typeof m.detail === 'string' ? m.detail : undefined }));
    });
  });

  let connecting = null;
  const get = async () => {
    if (conn) return conn;
    connecting ??= connect().then((c) => (conn = c)).finally(() => (connecting = null));
    return connecting;
  };

  return {
    async call(op, args) {
      if (closed) throw new VaultError('closed', { status: 503 });
      const c = await get();
      const id = ++seq;
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          pending.delete(id);
          reject(new VaultError('keyd_timeout', { status: 503 }));
        }, timeoutMs);
        pending.set(id, { resolve, reject, timer, socket: c.socket });
        if (!writeFrame(c.socket, { id, op, ...args })) {
          pending.delete(id);
          clearTimeout(timer);
          reject(new VaultError('keyd_unavailable', { status: 503 }));
        }
      });
    },
    async close() {
      closed = true;
      conn?.socket.end();
    },
  };
}

// ───────── App side ─────────

export class Vault {
  #backend;
  #store;
  #cache = new Map();
  #loading = new Map();
  #generation = 0;
  #cacheMax;
  #cacheTtl;
  #onEvent;

  constructor(options) {
    checkKeys(options, VAULT_KEYS, 'vault');
    const s = options.store;
    if (!s || ['get', 'create', 'replace', 'delete'].some((m) => typeof s[m] !== 'function')) {
      throw new TypeError('[lootless] vault.store must provide get(sub), create(sub, wrapped), replace(sub, wrapped), delete(sub)');
    }
    this.#store = s;
    if (options.onEvent !== undefined && typeof options.onEvent !== 'function') throw new TypeError('[lootless] vault.onEvent must be a function');
    this.#onEvent = options.onEvent ?? (() => {});
    const cache = options.cache ?? {};
    for (const k of Object.keys(cache)) if (!CACHE_KEYS.has(k)) throw new Error(`[lootless] unknown vault cache option "${k}"`);
    this.#cacheMax = positiveInt('vault.cache.max', cache.max ?? 10_000);
    this.#cacheTtl = positiveInt('vault.cache.ttlMs', cache.ttlMs ?? 5 * 60_000);
    if (options.remote !== undefined) {
      for (const k of ['keys', 'indexKey', 'fields', 'unsafeLocal']) {
        if (options[k] !== undefined) throw new Error(`[lootless] vault: "${k}" belongs to the key server, not to an app using remote`);
      }
      this.#backend = remoteBackend(options.remote);
    } else {
      const env = options.env ?? process.env.NODE_ENV ?? 'production';
      if (env === 'production' && options.unsafeLocal !== true) {
        throw new Error('[lootless] vault: keys in the app process are lost with the app process. In production run a key server (startKeyServer, bin/lootless-keyd.js) and pass remote: { socketPath, token }, or pass unsafeLocal: true to accept the risk');
      }
      this.#backend = localBackend(new KeyCore({ keys: options.keys, indexKey: options.indexKey, fields: options.fields, cache }));
    }
  }

  /** A vault that seals and opens values of one user only. Broker ops receive one scoped to their capability's user. */
  for(sub) {
    const user = idOf(sub, 'user id');
    return Object.freeze({
      seal: (field, recordId, value) => this.#seal(user, field, recordId, value),
      open: (field, recordId, envelope) => this.#open(user, field, recordId, envelope),
      index: (field, value) => this.index(field, value),
    });
  }

  /** Blind index for an equality lookup (e.g. users.email at login). Deterministic per field and index key. */
  async index(field, value) {
    if (value === null || value === undefined) throw new TypeError('[lootless] vault.index: value is required');
    return (await this.#call('index', { field, value: String(value) })).index;
  }

  /** Crypto-shredding: delete the user's key. Their values become unreadable everywhere, including in backups. */
  async forget(sub) {
    const user = idOf(sub, 'user id');
    this.#generation++;
    this.#cache.delete(user);
    await this.#store.delete(user);
    this.#cache.delete(user);
    await this.#call('forget', { sub: user });
    this.#onEvent({ type: 'vault_key_forgotten', sub: user });
  }

  /** Re-wrap a user's key under the current KEK (also done whenever an older one is used). */
  async rewrap(sub) {
    const user = idOf(sub, 'user id');
    this.#cache.delete(user);
    const wrapped = await this.#wrapped(user, false);
    if (wrapped) await this.#after(user, await this.#call('rewrap', { sub: user, wrapped }));
  }

  async close() {
    await this.#backend.close();
  }

  async #call(op, args) {
    try {
      return await this.#backend.call(op, args);
    } catch (e) {
      if (e instanceof VaultError && OPEN_FAILURES.has(e.reason)) this.#onEvent({ type: 'vault_open_failed', reason: e.reason, sub: args.sub, field: args.field });
      throw e;
    }
  }

  async #seal(user, field, recordId, value) {
    const rec = idOf(recordId, 'record id');
    if (value === undefined) throw new TypeError('[lootless] vault.seal: value is undefined');
    if (value === null) return null;
    if (JSON.stringify(value) === undefined) throw new TypeError('[lootless] vault.seal: value is not JSON-serializable');
    const wrapped = await this.#wrapped(user, true);
    const r = await this.#call('seal', { sub: user, wrapped, field, recordId: rec, value });
    await this.#after(user, r);
    return r.envelope;
  }

  async #open(user, field, recordId, envelope) {
    const rec = idOf(recordId, 'record id');
    if (envelope === null) return null;
    const wrapped = await this.#wrapped(user, false);
    if (!wrapped) {
      this.#onEvent({ type: 'vault_open_failed', reason: 'no_key', sub: user, field });
      throw new VaultError('no_key');
    }
    const r = await this.#call('open', { sub: user, wrapped, field, recordId: rec, envelope });
    await this.#after(user, r);
    return r.value;
  }

  /** Store a key the backend re-wrapped under the current KEK. */
  async #after(user, r) {
    if (!r.rewrapped) return;
    await this.#store.replace(user, r.rewrapped);
    this.#cache.delete(user);
    this.#onEvent({ type: 'vault_key_rewrapped', sub: user, from: r.from });
  }

  /** The user's wrapped key, from the cache or the store; created on first seal. Wrapped keys are not secret. */
  async #wrapped(user, create) {
    const hit = this.#cache.get(user);
    if (hit && hit.until > Date.now()) return hit.wrapped;
    const pending = this.#loading.get(user);
    if (pending) {
      const w = await pending;
      if (w || !create) return w;
      return this.#wrapped(user, create);
    }
    const p = this.#load(user, create).finally(() => this.#loading.delete(user));
    this.#loading.set(user, p);
    return p;
  }

  async #load(user, create) {
    const generation = this.#generation;
    let wrapped = await this.#store.get(user);
    if (wrapped === null || wrapped === undefined) {
      if (!create) return null;
      // Another instance may create one at the same moment: the store keeps the first, and everyone uses that.
      wrapped = await this.#store.create(user, (await this.#call('newKey', { sub: user })).wrapped);
    }
    // forget() during this load: use the key for this call only, never cache it
    if (generation === this.#generation) {
      this.#cache.delete(user);
      this.#cache.set(user, { wrapped, until: Date.now() + this.#cacheTtl });
      while (this.#cache.size > this.#cacheMax) this.#cache.delete(this.#cache.keys().next().value);
    }
    return wrapped;
  }
}

/**
 *   // production: keys live in a separate key server
 *   const vault = createVault({ remote: { socketPath: '/run/lootless/keyd.sock', token: process.env.VAULT_TOKEN }, store });
 *
 *   // development: keys in this process
 *   const vault = createVault({ keys: [{ id: 'k1', key }], indexKey, fields: { 'notes.text': {} }, store, env: 'development' });
 */
export function createVault(options) {
  return new Vault(options);
}
