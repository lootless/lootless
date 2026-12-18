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
// - Blind indexes (HMAC) allow equality lookups, such as finding a user by email, without storing the value. They
//   reveal which rows share a value; declare them only for fields that need lookup.
//
// Only Node's built-in primitives are used: AES-256-GCM, HKDF-SHA256, HMAC-SHA256.
import { createCipheriv, createDecipheriv, createHmac, hkdfSync, randomBytes } from 'node:crypto';
import { positiveInt } from './ratelimit.js';

const KEYS = new Set(['keys', 'indexKey', 'store', 'fields', 'cache', 'onEvent']);
const FIELD_KEYS = new Set(['index', 'normalize', 'pad']);
const CACHE_KEYS = new Set(['max', 'ttlMs']);
const KEY_ID = /^[A-Za-z0-9_-]{1,32}$/;
const FIELD_NAME = /^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*){0,3}$/;
const ENVELOPE = /^lv1\.([A-Za-z0-9_-]{16})\.([A-Za-z0-9_-]{22,})$/;
const WRAPPED = /^ldk1\.([A-Za-z0-9_-]{1,32})\.([A-Za-z0-9_-]{16})\.([A-Za-z0-9_-]{64})$/;
const MAX_SUB = 256;
const MAX_VALUE = 1024 * 1024;

export class VaultError extends Error {
  constructor(reason) {
    super(`vault: ${reason}`);
    this.reason = reason;
    this.status = 500;
  }
}

/** A new random 32-byte key, base64. For KEKs and the index key: `node -e "import('lootless/vault').then(m => console.log(m.generateVaultKey()))"` */
export function generateVaultKey() {
  return randomBytes(32).toString('base64');
}

/** In-memory wrapped-DEK store, for tests and development. Production stores wrapped DEKs in the app's database. */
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

const b64 = (buf) => buf.toString('base64url');
const unb64 = (s) => Buffer.from(s, 'base64url');

function gcmSeal(key, plaintext, aad) {
  const nonce = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', key, nonce);
  c.setAAD(aad);
  const body = Buffer.concat([c.update(plaintext), c.final(), c.getAuthTag()]);
  return { nonce, body };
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

function subOf(sub) {
  if ((typeof sub !== 'string' && typeof sub !== 'number') || String(sub).length === 0 || String(sub).length > MAX_SUB) {
    throw new TypeError('[lootless] vault: user id must be a non-empty string or number');
  }
  return String(sub);
}

function recordOf(recordId) {
  if ((typeof recordId !== 'string' && typeof recordId !== 'number') || String(recordId).length === 0 || String(recordId).length > MAX_SUB) {
    throw new TypeError('[lootless] vault: record id must be a non-empty string or number (generate ids before inserting)');
  }
  return String(recordId);
}

export class Vault {
  #keks = new Map();
  #current;
  #indexKey;
  #store;
  #fields = new Map();
  #cache = new Map();
  #creating = new Map();
  #generation = 0;
  #cacheMax;
  #cacheTtl;
  #onEvent;

  constructor(options) {
    if (!options || typeof options !== 'object') throw new TypeError('[lootless] createVault: options are required');
    for (const k of Object.keys(options)) if (!KEYS.has(k)) throw new Error(`[lootless] unknown vault option "${k}"`);
    if (!Array.isArray(options.keys) || options.keys.length === 0) {
      throw new TypeError('[lootless] vault.keys must be a non-empty array of { id, key }, current key first');
    }
    for (const k of options.keys) {
      if (!k || typeof k.id !== 'string' || !KEY_ID.test(k.id)) throw new TypeError('[lootless] vault.keys: each id must match [A-Za-z0-9_-]{1,32}');
      if (this.#keks.has(k.id)) throw new Error(`[lootless] vault.keys: duplicate id "${k.id}"`);
      this.#keks.set(k.id, toKey(k.key, `vault key "${k.id}"`));
    }
    this.#current = options.keys[0].id;
    const s = options.store;
    if (!s || ['get', 'create', 'replace', 'delete'].some((m) => typeof s[m] !== 'function')) {
      throw new TypeError('[lootless] vault.store must provide get(sub), create(sub, wrapped), replace(sub, wrapped), delete(sub)');
    }
    this.#store = s;
    if (!options.fields || typeof options.fields !== 'object') throw new TypeError('[lootless] vault.fields must declare every encrypted field');
    let needsIndex = false;
    for (const [name, def] of Object.entries(options.fields)) {
      if (!FIELD_NAME.test(name)) throw new Error(`[lootless] vault: invalid field name "${name}" (use table.column)`);
      const d = def ?? {};
      for (const k of Object.keys(d)) if (!FIELD_KEYS.has(k)) throw new Error(`[lootless] vault field ${name}: unknown option "${k}"`);
      if (d.index !== undefined && typeof d.index !== 'boolean') throw new TypeError(`[lootless] vault field ${name}: index must be a boolean`);
      if (d.normalize !== undefined && typeof d.normalize !== 'function') throw new TypeError(`[lootless] vault field ${name}: normalize must be a function`);
      const pad = d.pad === undefined ? 0 : positiveInt(`vault field ${name} pad`, d.pad);
      needsIndex ||= d.index === true;
      this.#fields.set(name, { index: d.index === true, normalize: d.normalize ?? ((v) => String(v)), pad, indexKey: null });
    }
    if (needsIndex) {
      this.#indexKey = toKey(options.indexKey, 'vault.indexKey');
      for (const [name, f] of this.#fields) {
        if (f.index) f.indexKey = Buffer.from(hkdfSync('sha256', this.#indexKey, Buffer.alloc(0), `lootless:index:v1:${name}`, 32));
      }
    } else if (options.indexKey !== undefined) toKey(options.indexKey, 'vault.indexKey');
    const c = options.cache ?? {};
    for (const k of Object.keys(c)) if (!CACHE_KEYS.has(k)) throw new Error(`[lootless] unknown vault cache option "${k}"`);
    this.#cacheMax = positiveInt('vault.cache.max', c.max ?? 10_000);
    this.#cacheTtl = positiveInt('vault.cache.ttlMs', c.ttlMs ?? 5 * 60_000);
    if (options.onEvent !== undefined && typeof options.onEvent !== 'function') throw new TypeError('[lootless] vault.onEvent must be a function');
    this.#onEvent = options.onEvent ?? (() => {});
  }

  /** A vault that can seal and open values of one user only. Broker ops receive one scoped to their capability's user. */
  for(sub) {
    const user = subOf(sub);
    return Object.freeze({
      seal: (field, recordId, value) => this.#seal(user, field, recordId, value),
      open: (field, recordId, envelope) => this.#open(user, field, recordId, envelope),
      index: (field, value) => this.index(field, value),
    });
  }

  /** Blind index for an equality lookup (e.g. users.email at login). Deterministic per field and index key. */
  index(field, value) {
    const f = this.#field(field);
    if (!f.index) throw new Error(`[lootless] vault field ${field} is not declared with index: true`);
    if (value === null || value === undefined) throw new TypeError('[lootless] vault.index: value is required');
    return b64(createHmac('sha256', f.indexKey).update(String(f.normalize(value))).digest().subarray(0, 16));
  }

  /** Crypto-shredding: delete the user's key. Their values become unreadable everywhere, including in backups. */
  async forget(sub) {
    const user = subOf(sub);
    this.#generation++;
    this.#evict(user);
    await this.#store.delete(user);
    this.#evict(user);
    this.#onEvent({ type: 'vault_key_forgotten', sub: user });
  }

  /** Re-wrap a user's DEK under the current KEK (also done lazily whenever an older one is unwrapped). */
  async rewrap(sub) {
    const user = subOf(sub);
    this.#evict(user);
    await this.#dek(user, { create: false });
  }

  #field(name) {
    const f = typeof name === 'string' ? this.#fields.get(name) : undefined;
    if (!f) throw new Error(`[lootless] vault: undeclared field "${String(name).slice(0, 64)}" (declare it in createVault({ fields }))`);
    return f;
  }

  async #seal(user, field, recordId, value) {
    const f = this.#field(field);
    const rec = recordOf(recordId);
    if (value === undefined) throw new TypeError('[lootless] vault.seal: value is undefined');
    if (value === null) return null;
    const text = JSON.stringify(value);
    if (text === undefined) throw new TypeError('[lootless] vault.seal: value is not JSON-serializable');
    let plain = Buffer.from(text);
    if (plain.length > MAX_VALUE) throw new RangeError('[lootless] vault.seal: value too large');
    // Pad to a multiple of `pad` bytes so ciphertext length reveals only a bucket. Trailing spaces are valid JSON.
    if (f.pad) plain = Buffer.concat([plain, Buffer.alloc(Math.ceil((plain.length + 1) / f.pad) * f.pad - plain.length, ' ')]);
    const dek = await this.#dek(user, { create: true });
    const { nonce, body } = gcmSeal(dek, plain, fieldAad(user, field, rec));
    return `lv1.${b64(nonce)}.${b64(body)}`;
  }

  async #open(user, field, recordId, envelope) {
    this.#field(field);
    const rec = recordOf(recordId);
    if (envelope === null) return null;
    const m = typeof envelope === 'string' ? ENVELOPE.exec(envelope) : null;
    if (!m) throw this.#fail('malformed', user, field);
    const dek = await this.#dek(user, { create: false });
    if (!dek) throw this.#fail('no_key', user, field);
    let plain;
    try {
      plain = gcmOpen(dek, unb64(m[1]), unb64(m[2]), fieldAad(user, field, rec));
    } catch {
      // wrong owner, wrong row or column, or tampered: indistinguishable on purpose
      throw this.#fail('open_failed', user, field);
    }
    return JSON.parse(plain.toString('utf8'));
  }

  #fail(reason, sub, field) {
    this.#onEvent({ type: 'vault_open_failed', reason, sub, field });
    return new VaultError(reason);
  }

  // Not zeroed on eviction: a seal or open that already holds the buffer may still be using it.
  #evict(user) {
    this.#cache.delete(user);
  }

  async #dek(user, { create }) {
    const hit = this.#cache.get(user);
    if (hit && hit.until > Date.now()) {
      this.#cache.delete(user); // refresh LRU position
      this.#cache.set(user, hit);
      return hit.dek;
    }
    if (hit) this.#evict(user);
    // Concurrent use in this process: share one load (an open that found no key does not satisfy a seal).
    const pending = this.#creating.get(user);
    if (pending) {
      const dek = await pending;
      if (dek || !create) return dek;
      return this.#dek(user, { create });
    }
    const p = this.#load(user, create).finally(() => this.#creating.delete(user));
    this.#creating.set(user, p);
    return p;
  }

  async #load(user, create) {
    const generation = this.#generation;
    let wrapped = await this.#store.get(user);
    if (wrapped === null || wrapped === undefined) {
      if (!create) return null;
      const fresh = randomBytes(32);
      // Another instance may create one at the same moment: the store keeps the first, and everyone uses that.
      wrapped = await this.#store.create(user, this.#wrap(user, fresh));
      fresh.fill(0);
    }
    const { dek, kid } = this.#unwrap(user, wrapped);
    if (kid !== this.#current) {
      await this.#store.replace(user, this.#wrap(user, dek));
      this.#onEvent({ type: 'vault_key_rewrapped', sub: user, from: kid, to: this.#current });
    }
    // forget() during this load: use the key for this call only, never cache it
    if (generation === this.#generation) this.#cache.set(user, { dek, until: Date.now() + this.#cacheTtl });
    while (this.#cache.size > this.#cacheMax) this.#evict(this.#cache.keys().next().value);
    return dek;
  }

  #wrap(user, dek) {
    const kid = this.#current;
    const { nonce, body } = gcmSeal(this.#keks.get(kid), dek, dekAad(kid, user));
    return `ldk1.${kid}.${b64(nonce)}.${b64(body)}`;
  }

  #unwrap(user, wrapped) {
    const m = typeof wrapped === 'string' ? WRAPPED.exec(wrapped) : null;
    if (!m) throw this.#fail('malformed_key', user, null);
    const kek = this.#keks.get(m[1]);
    if (!kek) throw this.#fail('unknown_kek', user, null);
    try {
      return { dek: gcmOpen(kek, unb64(m[2]), unb64(m[3]), dekAad(m[1], user)), kid: m[1] };
    } catch {
      // a wrapped key copied from another user, or tampered
      throw this.#fail('key_unwrap_failed', user, null);
    }
  }
}

/**
 *   const vault = createVault({
 *     keys: [{ id: 'k1', key: process.env.VAULT_KEY_K1 }],   // current first; older ids stay to open old data
 *     indexKey: process.env.VAULT_INDEX_KEY,                // only if a field has index: true
 *     store,                                               // where wrapped user keys live (your database)
 *     fields: { 'users.email': { index: true, normalize: (e) => e.trim().toLowerCase() }, 'notes.text': { pad: 64 } },
 *   });
 */
export function createVault(options) {
  return new Vault(options);
}
