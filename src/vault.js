// Vault: per-user field encryption, so data that leaves by another door (a DB dump, a leaked backup, a replica
// credential, an admin console) is ciphertext.
//
//   KEK (per deployment, versioned)  wraps  DEK (per user, stored wrapped)  encrypts  fields (AES-256-GCM)
//
// - Every value is bound to its owner, field, and record id (GCM additional data): a value copied into another row,
//   column, or user's record does not open.
// - A vault scoped to one user (vault.for(sub), and the vault a broker op receives) holds only that user's key, so a
//   broker query that returns someone else's row yields an error, not their data.
// - forget() deletes a user's wrapped DEK, and the key server refuses every copy of it while it runs (other app
//   instances' caches, restored backups). Retiring the KEK that wrapped old backups makes them unreadable for good.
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
// Write-only fields (writeOnly): the app seals to a public key (HPKE, RFC 9180) and holds no way to open the value;
// only a reader with the private key (createSealedReader, in a back-office process) can. A takeover of the app reads
// none of the values already stored. The key server signs each value (owner, field, record, envelope), and the reader
// checks that first, so a value planted with only the public key and database access is refused. They are not
// covered by forget(): delete the rows.
//
// Only Node's built-in primitives are used: AES-256-GCM, HKDF-SHA256, HMAC-SHA256, X25519.
import net from 'node:net';
import { createCipheriv, createDecipheriv, createHash, createHmac, createPrivateKey, createPublicKey, generateKeyPairSync, hkdfSync, randomBytes, sign, verify } from 'node:crypto';
import { rmSync, chmodSync, lstatSync } from 'node:fs';
import { positiveInt } from './ratelimit.js';
import { eventSink } from './events.js';
import { safeEqual } from './crypto.js';
import * as hpke from './hpke.js';

const VAULT_KEYS = new Set(['keys', 'indexKey', 'fields', 'remote', 'store', 'cache', 'onEvent', 'env', 'unsafeLocal', 'writeOnly', 'signing']);
const WRITE_ONLY_KEYS = new Set(['recipients', 'fields']);
const WRITE_ONLY_FIELD_KEYS = new Set(['recipient', 'pad']);
// lh1.<recipient>.<enc>.<ct>.<signer>.<signature>: the signature is the key server's, over the bound context
// …<signer>.<signedAt, seconds on the key server's clock>.<signature>
const SEALED = /^(lh1\.([A-Za-z0-9_-]{1,32})\.([A-Za-z0-9_-]{43})\.([A-Za-z0-9_-]{22,}))\.([A-Za-z0-9_-]{1,32})\.(0|[1-9][0-9]{0,11})\.([A-Za-z0-9_-]{86})$/;
const ED25519_PKCS8 = Buffer.from('302e020100300506032b657004220420', 'hex');
const ED25519_SPKI = Buffer.from('302a300506032b6570032100', 'hex');
/** What the key server signs for a write-only value: who it belongs to, where it lives, and the envelope's hash. */
const attestation = (sub, field, recordId, digest, signedAt) => Buffer.from(JSON.stringify(['lootless:attest:v1', sub, field, recordId, digest, signedAt]));
// Ed25519 encodings of small-order points (as in libsodium's blocklist; the top bit is ignored). A verify key like
// this accepts signatures nobody needed a private key to make.
const SMALL_ORDER = [
  '0000000000000000000000000000000000000000000000000000000000000000',
  '0100000000000000000000000000000000000000000000000000000000000000',
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a',
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
].map((h) => Buffer.from(h, 'hex'));
const smallOrder = (pk) => SMALL_ORDER.some((b) => b.subarray(0, 31).equals(pk.subarray(0, 31)) && b[31] === (pk[31] & 0x7f));
const envelopeDigest = (prefix) => createHash('sha256').update(prefix).digest('base64url');
const SERVER_KEYS = new Set(['socketPath', 'token', 'keys', 'indexKey', 'fields', 'limits', 'cache', 'onEvent', 'logger', 'maxConnections', 'signing', 'writeOnlyFields']);
const REMOTE_KEYS = new Set(['socketPath', 'token', 'timeoutMs']);
const FIELD_KEYS = new Set(['index', 'normalize', 'pad']);
const CACHE_KEYS = new Set(['max', 'ttlMs']);
const LIMIT_KEYS = new Set(['usersPerMinute', 'opsPerUserPerMinute', 'indexPerMinute', 'forgottenKeys']);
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
const OPEN_FAILURES = new Set(['malformed', 'open_failed', 'no_key', 'malformed_key', 'unknown_kek', 'key_unwrap_failed', 'key_forgotten']);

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
    // only the key it was asked about: by now the user may have a new one
    delete: async (sub, wrapped) => void ((wrapped === undefined || m.get(sub) === wrapped) && m.delete(sub)),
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
/** Strict: a string that is not the canonical encoding of its bytes is refused, so one value has one spelling. */
const unb64 = (s) => {
  const buf = Buffer.from(s, 'base64url');
  if (buf.toString('base64url') !== s) throw new VaultError('malformed');
  return buf;
};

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

/** Pad to a multiple of `pad` bytes so ciphertext length reveals only a bucket. Trailing spaces are valid JSON. */
function padded(value, pad) {
  const plain = Buffer.from(JSON.stringify(value));
  if (plain.length > MAX_VALUE) throw new VaultError('too_large', { status: 413 });
  return pad ? Buffer.concat([plain, Buffer.alloc(Math.ceil((plain.length + 1) / pad) * pad - plain.length, ' ')]) : plain;
}

const sealedInfo = (rid) => Buffer.from(JSON.stringify(['lootless:sealed:v1', rid]));
const sealedAad = (sub, field, recordId) => Buffer.from(JSON.stringify(['lootless:sealed:v1', sub, field, recordId]));

/**
 * A key pair for write-only fields: the public key ("lpk1.…") goes to the app, the private key ("lsk1.…") only to the
 * reader. The prefixes keep the two from being swapped by mistake.
 */
export function generateSealingKeyPair() {
  const { publicKey, privateKey } = hpke.generateKeyPair();
  return { publicKey: `lpk1.${b64(publicKey)}`, privateKey: `lsk1.${b64(privateKey)}` };
}

const KEY_KINDS = {
  lpk1: { other: 'lsk1', kind: 'public sealing key', from: 'generateSealingKeyPair()' },
  lsk1: { other: 'lpk1', kind: 'PRIVATE sealing key', from: 'generateSealingKeyPair()' },
  lav1: { other: 'las1', kind: 'public verify key', from: 'generateSigningKeyPair()' },
  las1: { other: 'lav1', kind: 'PRIVATE signing key', from: 'generateSigningKeyPair()' },
};

/**
 * A key pair for the key server's signatures on write-only values: the signing key ("las1.…") goes to the key server
 * only, the verify key ("lav1.…") to readers.
 */
export function generateSigningKeyPair() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return {
    signingKey: `las1.${privateKey.export({ format: 'jwk' }).d}`,
    verifyKey: `lav1.${publicKey.export({ format: 'jwk' }).x}`,
  };
}

/** { id, key: KeyObject } from { id, key: 'las1.…' } */
function signerOf(signing, what) {
  if (signing === undefined) return null;
  if (!signing || typeof signing.id !== 'string' || !KEY_ID.test(signing.id)) throw new TypeError(`[lootless] ${what}: signing must be { id, key } with an id matching [A-Za-z0-9_-]{1,32}`);
  const seed = typedKey(signing.key, 'las1', `${what} signing key`);
  return { id: signing.id, key: createPrivateKey({ key: Buffer.concat([ED25519_PKCS8, seed]), format: 'der', type: 'pkcs8' }) };
}

function typedKey(value, prefix, what) {
  const { other, from } = KEY_KINDS[prefix];
  if (typeof value === 'string' && value.startsWith(`${other}.`)) {
    throw new TypeError(`[lootless] ${what}: this is a ${KEY_KINDS[other].kind} (${other}.…); it takes the ${KEY_KINDS[prefix].kind} (${prefix}.…)`);
  }
  if (typeof value !== 'string' || !value.startsWith(`${prefix}.`)) throw new TypeError(`[lootless] ${what} must be a ${prefix}.… key from ${from}`);
  let raw;
  try {
    raw = unb64(value.slice(5));
  } catch {
    raw = null;
  }
  if (!raw || raw.length !== 32) throw new TypeError(`[lootless] ${what} is not a valid ${prefix} key`);
  return raw;
}

/**
 * Opens write-only values. Run it where the app is not: a back-office job, a payment worker.
 *   const reader = createSealedReader({ keys: { r1: process.env.SEALING_PRIVATE_KEY_R1 }, verifyKeys: { s1: process.env.KEYD_VERIFY_KEY_S1 } });
 *
 * distrust: [{ from, to }] (Dates or ms) refuses values the key server signed in those windows, such as while the app
 * was compromised and could have obtained signatures for values of its choosing.
 *   const card = reader.open('payments.card', row.id, row.owner, row.card);
 */
export function createSealedReader({ keys, verifyKeys, distrust = [], ...rest } = {}) {
  for (const k of Object.keys(rest)) throw new Error(`[lootless] unknown sealed reader option "${k}"`);
  if (!keys || typeof keys !== 'object' || Object.keys(keys).length === 0) throw new TypeError('[lootless] sealed reader: keys must map recipient ids to private keys');
  if (!verifyKeys || typeof verifyKeys !== 'object' || Object.keys(verifyKeys).length === 0) {
    throw new TypeError("[lootless] sealed reader: verifyKeys must map signer ids to the key server's verify keys (lav1.…)");
  }
  const priv = new Map();
  for (const [id, key] of Object.entries(keys)) {
    if (!KEY_ID.test(id)) throw new TypeError('[lootless] sealed reader: recipient ids must match [A-Za-z0-9_-]{1,32}');
    priv.set(id, typedKey(key, 'lsk1', `sealed reader key "${id}"`));
  }
  const verifiers = new Map();
  for (const [id, key] of Object.entries(verifyKeys)) {
    if (!KEY_ID.test(id)) throw new TypeError('[lootless] sealed reader: signer ids must match [A-Za-z0-9_-]{1,32}');
    const pk = typedKey(key, 'lav1', `sealed reader verify key "${id}"`);
    if (smallOrder(pk)) throw new TypeError(`[lootless] sealed reader verify key "${id}" is a weak (small-order) key that accepts forged signatures`);
    verifiers.set(id, createPublicKey({ key: Buffer.concat([ED25519_SPKI, pk]), format: 'der', type: 'spki' }));
  }
  if (!Array.isArray(distrust)) throw new TypeError('[lootless] sealed reader: distrust must be an array of { from, to }');
  const windows = distrust.map((w) => {
    const from = w?.from instanceof Date ? w.from.getTime() : w?.from;
    const to = w?.to instanceof Date ? w.to.getTime() : w?.to;
    if (!Number.isFinite(from) || !Number.isFinite(to) || from > to) throw new TypeError('[lootless] sealed reader: each distrust window needs from <= to (Dates or ms)');
    // seconds instead of milliseconds would make a window in 1970 that distrusts nothing
    if (from < 1e12) throw new TypeError('[lootless] sealed reader: distrust times are Dates or milliseconds (this one reads as before 2001: seconds?)');
    return { from: Math.floor(from / 1000), to: Math.ceil(to / 1000) };
  });
  return Object.freeze({
    open(field, recordId, sub, envelope) {
      if (envelope === null) return null;
      const m = typeof envelope === 'string' ? SEALED.exec(envelope) : null;
      if (!m) throw new VaultError('malformed');
      const [, prefix, rid, encText, ctText, signer, signedAtText, sigText] = m;
      const signedAt = Number(signedAtText);
      const key = priv.get(rid);
      if (!key) throw new VaultError('unknown_recipient');
      const verifier = verifiers.get(signer);
      if (!verifier) throw new VaultError('unknown_signer');
      const user = idOf(sub, 'user id');
      const rec = idOf(recordId, 'record id');
      const enc = unb64(encText);
      const ct = unb64(ctText);
      const sig = unb64(sigText);
      // The signature first: a value the key server did not sign for this user, field, and record was not written by
      // the app (anyone with the public key can seal), so it is refused before it is decrypted.
      if (!verify(null, attestation(user, String(field), rec, envelopeDigest(prefix), signedAt), verifier, sig)) throw new VaultError('bad_signature');
      if (windows.some((w) => signedAt >= w.from && signedAt <= w.to)) throw new VaultError('distrusted');
      try {
        return JSON.parse(hpke.open({ privateKey: key, enc, ct, info: sealedInfo(rid), aad: sealedAad(user, String(field), rec) }).toString('utf8'));
      } catch {
        throw new VaultError('open_failed');
      }
    },
  });
}

function writeOnlyFields(options) {
  const out = new Map();
  if (options === undefined) return out;
  checkKeys(options, WRITE_ONLY_KEYS, 'vault.writeOnly');
  const recipients = new Map();
  for (const [id, key] of Object.entries(options.recipients ?? {})) {
    if (!KEY_ID.test(id)) throw new TypeError('[lootless] vault.writeOnly.recipients: ids must match [A-Za-z0-9_-]{1,32}');
    const pk = typedKey(key, 'lpk1', `vault.writeOnly recipient "${id}"`);
    try {
      hpke.seal({ publicKey: pk, info: Buffer.alloc(0), aad: Buffer.alloc(0), plaintext: Buffer.alloc(0) }); // a key nothing can open is refused now, not at the reader
    } catch {
      throw new TypeError(`[lootless] vault.writeOnly recipient "${id}" is not a usable public key`);
    }
    recipients.set(id, pk);
  }
  for (const [name, def] of Object.entries(options.fields ?? {})) {
    if (!FIELD_NAME.test(name)) throw new Error(`[lootless] vault: invalid field name "${name}" (use table.column)`);
    checkKeys(def ?? {}, WRITE_ONLY_FIELD_KEYS, `vault.writeOnly field ${name}`);
    if (!recipients.has(def?.recipient)) throw new Error(`[lootless] vault.writeOnly field ${name}: recipient must name one of writeOnly.recipients`);
    out.set(name, { recipient: def.recipient, publicKey: recipients.get(def.recipient), pad: def.pad === undefined ? 0 : positiveInt(`vault.writeOnly field ${name} pad`, def.pad) });
  }
  if (out.size === 0) throw new Error('[lootless] vault.writeOnly: declare at least one field');
  return out;
}

function idOf(value, what) {
  // numbers must be safe integers: NaN or Infinity (a missing column through Number()) gave many rows the same id
  if ((typeof value !== 'string' && !(typeof value === 'number' && Number.isSafeInteger(value))) || String(value).length === 0 || String(value).length > MAX_ID) {
    throw new TypeError(`[lootless] vault: ${what} must be a non-empty string or number${what === 'record id' ? ' (generate ids before inserting)' : ''}`);
  }
  return String(value);
}

// ───────── Key core: the only code that touches keys (in the key server, or in the app with local keys) ─────────

const fingerprint = (key) => createHash('sha256').update(key).digest('base64url');

class KeyCore {
  #keks = new Map();
  #current;
  #fields = new Map();
  #cache = new Map();
  #cacheMax;
  #cacheTtl;
  /**
   * Fingerprints of keys deleted by forget(): of the key itself, so that every wrapped copy stops working (cached by
   * another app instance, or in a backup from before a KEK rotation, which wraps the same key in other bytes).
   */
  #forgotten = new Set();

  #maxForgotten;

  #signer;

  #attestable;

  constructor({ keys, indexKey, fields, cache = {}, signing, writeOnlyFields, maxForgotten = 1_000_000 }) {
    this.#maxForgotten = maxForgotten;
    this.#signer = signerOf(signing, 'vault');
    if (writeOnlyFields !== undefined) {
      if (!Array.isArray(writeOnlyFields) || writeOnlyFields.some((n) => typeof n !== 'string' || !FIELD_NAME.test(n))) {
        throw new TypeError('[lootless] vault writeOnlyFields must list field names (table.column)');
      }
      this.#attestable = new Set(writeOnlyFields);
    }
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
    const plain = padded(value, f.pad);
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

  /** Sign a write-only value's envelope digest for this user, field, and record. */
  attest(sub, field, recordId, digest) {
    if (!this.#signer) throw new VaultError('attest_unavailable', { status: 503, detail: 'write-only fields need a signing key on the key server (signing: { id, key }, from generateSigningKeyPair())' });
    if (typeof sub !== 'string' || sub.length === 0) throw new VaultError('bad_request', { status: 400, detail: 'user id required' });
    if (typeof field !== 'string' || !FIELD_NAME.test(field)) throw new VaultError('bad_request', { status: 400, detail: 'invalid field name' });
    if (this.#attestable && !this.#attestable.has(field)) throw new VaultError('not_write_only', { status: 403, detail: `field ${field} is not in the key server's writeOnlyFields` });
    if (typeof digest !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(digest)) throw new VaultError('bad_request', { status: 400, detail: 'invalid digest' });
    const signedAt = Math.floor(Date.now() / 1000); // the key server's clock: readers can distrust a time window
    return { signer: this.#signer.id, signedAt, sig: b64(sign(null, attestation(sub, field, recordId, digest, signedAt), this.#signer.key)) };
  }

  get canSign() {
    return this.#signer !== null;
  }

  forget(sub, wrapped = []) {
    this.#cache.delete(sub);
    for (const w of wrapped) {
      if (typeof w !== 'string') continue;
      let mark;
      try {
        mark = fingerprint(this.#unwrap(sub, w).dek);
      } catch {
        continue; // it does not open here, so there is nothing to refuse
      }
      // Full: an error, not the oldest one out. Whoever may call this could otherwise push out a key that must stay refused.
      if (!this.#forgotten.has(mark) && this.#forgotten.size >= this.#maxForgotten) throw new VaultError('forgotten_full', { status: 503 });
      this.#forgotten.add(mark);
    }
  }

  #dek(sub, wrapped) {
    const hit = this.#cache.get(sub);
    if (hit && hit.wrapped === wrapped && hit.until > Date.now()) {
      this.#cache.delete(sub); // refresh LRU position
      this.#cache.set(sub, hit);
      return { dek: hit.dek };
    }
    const { dek, kid } = this.#unwrap(sub, wrapped);
    if (this.#forgotten.size > 0 && this.#forgotten.has(fingerprint(dek))) throw new VaultError('key_forgotten');
    // Lazy rotation: hand back the key wrapped under the current KEK, for the store
    const rewrapped = kid === this.#current ? undefined : this.#wrap(sub, dek);
    this.#cache.delete(sub);
    this.#cache.set(sub, { wrapped: rewrapped ?? wrapped, dek, until: Date.now() + this.#cacheTtl });
    while (this.#cache.size > this.#cacheMax) this.#cache.delete(this.#cache.keys().next().value);
    return { dek, rewrapped, from: rewrapped ? kid : undefined };
  }

  #unwrap(sub, wrapped) {
    const m = typeof wrapped === 'string' ? WRAPPED.exec(wrapped) : null;
    if (!m) throw new VaultError('malformed_key');
    const kek = this.#keks.get(m[1]);
    if (!kek) throw new VaultError('unknown_kek');
    try {
      return { dek: gcmOpen(kek, unb64(m[2]), unb64(m[3]), dekAad(m[1], sub)), kid: m[1] };
    } catch {
      throw new VaultError('key_unwrap_failed'); // a wrapped key copied from another user, or tampered
    }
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
        case 'attest': return core.attest(a.sub, a.field, a.recordId, a.digest);
        case 'forget':
          core.forget(a.sub, a.wrapped);
          return {};
        default: throw new VaultError('unknown_op');
      }
    },
    close: async () => {},
  };
}

// ───────── Key server ─────────
//
// Protocol over a Unix socket (named pipe on Windows): 4-byte length + JSON frames.
//   server → hello { nonce: Ns }
//   client → auth  { nonce: Nc, mac: HMAC(token, client | Ns | Nc) }
//   server → ok    { mac: HMAC(token, server | Ns | Nc) }
// Then every frame is { c } = AES-256-GCM under per-direction keys from HKDF(token, Ns | Nc) with counter nonces, so a
// process that relays the handshake between the app and the key server can neither read nor alter what follows.

const HELLO = 'lootless:keyd:v1';
const PREAUTH_FRAME = 512;
const MAX_FRAME = 4 * MAX_VALUE;
const MAX_PREAUTH = 16;
// what all connections together may keep in memory: frames not complete yet, and replies not read yet. Out of memory, the
// key server would start again without its list of forgotten keys.
const MAX_HELD = 32 * 2 ** 20;
const proof = (token, role, ns, nc) => createHmac('sha256', token).update(`${HELLO}:${role}:${ns}:${nc}`).digest('base64url');

function sessionKeys(token, ns, nc) {
  const k = Buffer.from(hkdfSync('sha256', token, Buffer.from(`${ns}:${nc}`), `${HELLO}:session`, 64));
  return { toServer: k.subarray(0, 32), toClient: k.subarray(32) };
}

/** One direction of an established session: strictly ordered frames, so the counter is the nonce. */
class Lane {
  #key;
  #n = 0n;
  constructor(key) {
    this.#key = key;
  }
  #nonce() {
    const nonce = Buffer.alloc(12);
    nonce.writeBigUInt64BE(this.#n++, 4);
    return nonce;
  }
  seal(obj) {
    const text = JSON.stringify(obj); // before the counter moves: what is not JSON would leave the two ends out of step
    const c = createCipheriv('aes-256-gcm', this.#key, this.#nonce());
    return { c: b64(Buffer.concat([c.update(text), c.final(), c.getAuthTag()])) };
  }
  open(frame) {
    if (typeof frame?.c !== 'string') throw new Error('plaintext frame');
    const body = unb64(frame.c);
    if (body.length < 16) throw new Error('short frame');
    const d = createDecipheriv('aes-256-gcm', this.#key, this.#nonce());
    d.setAuthTag(body.subarray(body.length - 16));
    return JSON.parse(Buffer.concat([d.update(body.subarray(0, body.length - 16)), d.final()]).toString('utf8'));
  }
}

function sendFrame(socket, obj) {
  if (socket.destroyed) return false;
  const body = Buffer.from(JSON.stringify(obj));
  const head = Buffer.alloc(4);
  head.writeUInt32BE(body.length);
  socket.write(Buffer.concat([head, body]));
  return true;
}

/**
 * Frame reader: limit() bounds each frame (small before authentication); a frame is copied once, when complete.
 * holds(size): called with the bytes of the frame being read; false ends the connection.
 */
function readFrames(socket, limit, handler, holds = () => true) {
  let chunks = [];
  let size = 0;
  socket.on('data', (chunk) => {
    chunks.push(chunk);
    size += chunk.length;
    while (size >= 4 && !socket.destroyed) {
      if (chunks[0].length < 4) chunks = [Buffer.concat(chunks)];
      const len = chunks[0].readUInt32BE(0);
      if (len > limit()) return socket.destroy();
      if (size < 4 + len) break;
      const all = chunks.length === 1 ? chunks[0] : Buffer.concat(chunks);
      const rest = all.subarray(4 + len);
      let msg;
      try {
        msg = JSON.parse(all.subarray(4, 4 + len).toString('utf8'));
      } catch {
        return socket.destroy();
      }
      chunks = rest.length ? [rest] : [];
      size = rest.length;
      handler(msg);
    }
    if (!holds(size)) socket.destroy();
  });
}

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

/** Failures to open a value that the key server reports in a minute. */
const MAX_REPORTS = 100;
const str = (v, max) => typeof v === 'string' && v.length > 0 && v.length <= max;

/**
 * Run the key server: a separate process (ideally its own container and user) that holds every key. See
 * bin/lootless-keyd.js. Put the socket in a directory only the key server's user can write to.
 *
 *   await startKeyServer({ socketPath: '/run/lootless/keyd.sock', token, keys: [{ id: 'k1', key }], indexKey, fields })
 */
export async function startKeyServer(options) {
  checkKeys(options, SERVER_KEYS, 'key server');
  const { socketPath } = options;
  if (!str(socketPath, 1024)) throw new TypeError('[lootless] key server: socketPath is required');
  const logger = options.logger ?? console;
  if (typeof logger !== 'object' || logger === null) throw new TypeError('[lootless] key server: logger must be an object');
  if (options.onEvent !== undefined && typeof options.onEvent !== 'function') throw new TypeError('[lootless] key server: onEvent must be a function');
  const token = toKey(options.token, 'key server token');
  const onEvent = eventSink(options.onEvent ?? ((e) => logger.warn?.(`[lootless] keyd ${JSON.stringify(e)}`)));
  const core = new KeyCore({ keys: options.keys, indexKey: options.indexKey, fields: options.fields, cache: options.cache, signing: options.signing, writeOnlyFields: options.writeOnlyFields, maxForgotten: positiveInt('limits.forgottenKeys', options.limits?.forgottenKeys ?? 1_000_000) });
  const limits = new Limits(options.limits ?? {}, onEvent);
  const maxConnections = positiveInt('key server maxConnections', options.maxConnections ?? 64);

  const handle = (m) => {
    const sub = m.sub === undefined ? undefined : idOf(m.sub, 'user id');
    switch (m.op) {
      case 'newKey': limits.user(sub); return { wrapped: core.newKey(sub) };
      case 'seal': limits.user(sub); return core.seal(sub, m.wrapped, m.field, idOf(m.recordId, 'record id'), m.value);
      case 'open': limits.user(sub); return core.open(sub, m.wrapped, m.field, idOf(m.recordId, 'record id'), m.envelope);
      case 'rewrap': limits.user(sub); return core.rewrap(sub, m.wrapped);
      case 'index': limits.index(); return { index: core.index(m.field, m.value) };
      case 'attest': limits.user(idOf(m.sub, 'user id')); return core.attest(sub, m.field, idOf(m.recordId, 'record id'), m.digest);
      case 'forget': limits.user(sub); core.forget(sub, Array.isArray(m.wrapped) ? m.wrapped.slice(0, 8) : []); return {};
      default: throw new VaultError('unknown_op');
    }
  };

  // an event that a client can cause is not logged as often as it comes; and what one that holds the token sends as a
  // name is not logged as it came
  const windows = new Map(); // type → { since, count }
  const report = (event) => {
    const now = Date.now();
    let w = windows.get(event.type);
    if (!w) windows.set(event.type, (w = { since: now, count: 0 }));
    if (now - w.since >= 60_000) {
      if (w.count > MAX_REPORTS) onEvent({ type: event.type, reason: 'not_reported', count: w.count - MAX_REPORTS });
      w.since = now;
      w.count = 0;
    }
    if (++w.count <= MAX_REPORTS) onEvent(event);
  };
  const name = (v) => (str(v, 256) ? v : typeof v === 'number' ? v : undefined);
  const reportFailure = (reason, req) => report({ type: 'vault_open_failed', reason, sub: name(req.sub), field: name(req.field) });

  let preauth = 0;
  const sockets = new Set();
  const partial = new Map(); // socket → bytes of a frame that is not complete
  const heldTooMuch = () => {
    let held = 0;
    for (const s of sockets) held += (partial.get(s) ?? 0) + s.writableLength;
    return held > MAX_HELD;
  };
  const server = net.createServer((socket) => {
    if (preauth >= MAX_PREAUTH) return socket.destroy();
    preauth++;
    sockets.add(socket);
    const ns = randomBytes(16).toString('base64url');
    let lanes = null;
    const leavePreauth = () => {
      if (lanes === null && preauth > 0) preauth--;
    };
    const timer = setTimeout(() => socket.destroy(), 2_000);
    socket.on('error', () => {});
    socket.on('close', () => {
      clearTimeout(timer);
      sockets.delete(socket);
      partial.delete(socket);
      leavePreauth();
    });
    sendFrame(socket, { t: 'hello', nonce: ns });
    readFrames(socket, () => (lanes ? MAX_FRAME : PREAUTH_FRAME), (m) => {
      if (!lanes) {
        if (m?.t !== 'auth' || !str(m.mac, 64) || !str(m.nonce, 64) || !safeEqual(m.mac, proof(token, 'client', ns, m.nonce))) {
          report({ type: 'vault_keyd_auth_failed' });
          return socket.destroy();
        }
        leavePreauth();
        const k = sessionKeys(token, ns, m.nonce);
        lanes = { in: new Lane(k.toServer), out: new Lane(k.toClient) };
        clearTimeout(timer);
        return sendFrame(socket, { t: 'ok', mac: proof(token, 'server', ns, m.nonce) });
      }
      let req;
      try {
        req = lanes.in.open(m);
      } catch {
        report({ type: 'vault_keyd_frame_rejected' });
        return socket.destroy();
      }
      if (!req || typeof req !== 'object' || !Number.isSafeInteger(req.id)) return socket.destroy();
      let reply;
      try {
        reply = { id: req.id, ok: true, ...handle(req) };
      } catch (e) {
        if (e instanceof VaultError) {
          if (OPEN_FAILURES.has(e.reason)) reportFailure(e.reason, req);
          reply = { id: req.id, ok: false, reason: e.reason, status: e.status, detail: e.message.slice(7) };
        } else reply = { id: req.id, ok: false, reason: 'bad_request', status: 400, detail: String(e?.message ?? e).slice(0, 200) };
      }
      sendFrame(socket, lanes.out.seal(reply));
      if (heldTooMuch()) tooMuch();
      else if (socket.writableNeedDrain && !socket.isPaused()) {
        // replies are not being read: no more requests until they are
        socket.pause();
        socket.once('drain', () => socket.resume());
      }
    }, (size) => {
      if (size) partial.set(socket, size);
      else partial.delete(socket);
      if (!size || !heldTooMuch()) return true;
      tooMuch();
      return false;
    });
    function tooMuch() {
      report({ type: 'vault_keyd_overloaded' });
      socket.destroy();
    }
  });
  server.maxConnections = maxConnections;

  if (process.platform !== 'win32') {
    let st = null;
    try {
      st = lstatSync(socketPath);
    } catch {
      /* not there */
    }
    if (st && !st.isSocket()) throw new Error(`[lootless] key server: ${socketPath} exists and is not a socket`);
    if (st) rmSync(socketPath, { force: true });
  }
  await new Promise((resolve, reject) => {
    // created owner-only from the start (no window between bind and chmod)
    const umask = process.platform === 'win32' ? null : process.umask(0o177);
    server.once('error', (e) => {
      if (umask !== null) process.umask(umask);
      reject(e);
    });
    server.listen(socketPath, () => {
      if (umask !== null) {
        process.umask(umask);
        chmodSync(socketPath, 0o600);
      }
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

/** App side of the key server: one authenticated, encrypted connection; requests matched by id; reconnects on demand. */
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
    const nc = randomBytes(16).toString('base64url');
    let ns = null;
    let lanes = null;
    const fail = (reason) => {
      socket.destroy();
      reject(new VaultError(reason, { status: 503 }));
    };
    const timer = setTimeout(() => fail('keyd_unavailable'), timeoutMs);
    socket.on('error', () => {});
    socket.on('close', () => {
      clearTimeout(timer);
      if (!lanes) fail('keyd_unavailable');
      if (conn?.socket === socket) conn = null;
      for (const [id, p] of pending) {
        if (p.socket !== socket) continue;
        pending.delete(id);
        clearTimeout(p.timer);
        p.reject(new VaultError('keyd_unavailable', { status: 503 }));
      }
    });
    readFrames(socket, () => (lanes ? MAX_FRAME : PREAUTH_FRAME), (m) => {
      if (!lanes) {
        if (ns === null && m?.t === 'hello' && str(m.nonce, 64)) {
          ns = m.nonce;
          return sendFrame(socket, { t: 'auth', nonce: nc, mac: proof(token, 'client', ns, nc) });
        }
        if (ns !== null && m?.t === 'ok' && str(m.mac, 64) && safeEqual(m.mac, proof(token, 'server', ns, nc))) {
          const k = sessionKeys(token, ns, nc);
          lanes = { out: new Lane(k.toServer), in: new Lane(k.toClient) };
          clearTimeout(timer);
          return resolve({ socket, lanes });
        }
        return fail('keyd_auth_failed');
      }
      let reply;
      try {
        reply = lanes.in.open(m);
      } catch {
        return socket.destroy(); // pending calls are rejected on close
      }
      const p = pending.get(reply?.id);
      if (!p) return;
      pending.delete(reply.id);
      clearTimeout(p.timer);
      if (reply.ok === true) p.resolve(reply);
      else p.reject(new VaultError(String(reply.reason ?? 'error'), { status: [400, 413, 503].includes(reply.status) ? reply.status : 500, detail: typeof reply.detail === 'string' ? reply.detail : undefined }));
    });
  });

  let connecting = null;
  const get = async () => {
    if (conn) return conn;
    connecting ??= connect().then((c) => {
      if (closed) {
        c.socket.end();
        throw new VaultError('closed', { status: 503 });
      }
      return (conn = c);
    }).finally(() => (connecting = null));
    return connecting;
  };

  return {
    async call(op, args) {
      if (closed) throw new VaultError('closed', { status: 503 });
      const c = await get();
      if (closed) throw new VaultError('closed', { status: 503 });
      const id = ++seq;
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          pending.delete(id);
          reject(new VaultError('keyd_timeout', { status: 503 }));
        }, timeoutMs);
        pending.set(id, { resolve, reject, timer, socket: c.socket });
        if (!sendFrame(c.socket, c.lanes.out.seal({ id, op, ...args }))) {
          pending.delete(id);
          clearTimeout(timer);
          reject(new VaultError('keyd_unavailable', { status: 503 }));
        }
      });
    },
    async close() {
      closed = true;
      conn?.socket.end();
      conn = null;
    },
  };
}

// ───────── App side ─────────

export class Vault {
  #backend;
  #writeOnly;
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
    this.#onEvent = eventSink(options.onEvent ?? (() => {}));
    const cache = options.cache ?? {};
    for (const k of Object.keys(cache)) if (!CACHE_KEYS.has(k)) throw new Error(`[lootless] unknown vault cache option "${k}"`);
    this.#cacheMax = positiveInt('vault.cache.max', cache.max ?? 10_000);
    this.#cacheTtl = positiveInt('vault.cache.ttlMs', cache.ttlMs ?? 5 * 60_000);
    this.#writeOnly = writeOnlyFields(options.writeOnly);
    for (const name of Object.keys(options.fields ?? {})) {
      if (this.#writeOnly.has(name)) throw new Error(`[lootless] vault: field ${name} is declared both in fields and in writeOnly`);
    }
    if (options.remote !== undefined) {
      for (const k of ['keys', 'indexKey', 'fields', 'unsafeLocal', 'signing']) {
        if (options[k] !== undefined) throw new Error(`[lootless] vault: "${k}" belongs to the key server, not to an app using remote`);
      }
      this.#backend = remoteBackend(options.remote);
    } else {
      const env = options.env ?? process.env.NODE_ENV ?? 'production';
      // anything but development or test (staging, prod, a typo) gets production's safeguards
      if (env !== 'development' && env !== 'test' && options.unsafeLocal !== true) {
        throw new Error('[lootless] vault: keys in the app process are lost with the app process. In production run a key server (startKeyServer, bin/lootless-keyd.js) and pass remote: { socketPath, token }, or pass unsafeLocal: true to accept the risk');
      }
      const core = new KeyCore({ keys: options.keys, indexKey: options.indexKey, fields: options.fields, cache, signing: options.signing, writeOnlyFields: this.#writeOnly.size ? [...this.#writeOnly.keys()] : undefined });
      if (this.#writeOnly.size && !core.canSign) throw new Error('[lootless] vault: write-only fields need signing: { id, key } (generateSigningKeyPair()); in production it lives on the key server');
      this.#backend = localBackend(core);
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
    const stored = await this.#store.get(user);
    const wrapped = new Set([this.#cache.get(user)?.wrapped, stored].filter((w) => typeof w === 'string'));
    this.#cache.delete(user);
    // The store first: a user who comes back meanwhile, on another instance, gets a new key that nothing here deletes
    if (typeof stored === 'string') await this.#store.delete(user, stored);
    try {
      // The key server refuses this key from now on, so copies cached by other app instances stop working.
      await this.#call('forget', { sub: user, wrapped: [...wrapped] });
    } catch (e) {
      // not refused yet: put the key back, so that a retry can name it (create keeps a new one, if there is one by now)
      if (typeof stored === 'string') await this.#store.create(user, stored);
      throw e;
    }
    this.#cache.delete(user);
    await this.#dropIfForgotten(user); // another instance may have re-wrapped the key meanwhile
    this.#onEvent({ type: 'vault_key_forgotten', sub: user });
  }

  /** Re-wrap a user's key under the current KEK (also done whenever an older one is used). */
  async rewrap(sub) {
    const user = idOf(sub, 'user id');
    const generation = this.#generation;
    this.#cache.delete(user);
    const wrapped = await this.#wrapped(user, false);
    if (wrapped) await this.#after(user, await this.#call('rewrap', { sub: user, wrapped }), generation);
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
    const w = this.#writeOnly.get(field);
    if (w) {
      // sealed to the recipient's public key, here in the app: nothing here can open it again
      const { enc, ct } = hpke.seal({ publicKey: w.publicKey, info: sealedInfo(w.recipient), aad: sealedAad(user, field, rec), plaintext: padded(value, w.pad) });
      const prefix = `lh1.${w.recipient}.${b64(enc)}.${b64(ct)}`;
      // the key server signs it, so a value written straight into the database by someone holding only the public
      // key is refused by the reader
      const { signer, signedAt, sig } = await this.#call('attest', { sub: user, field, recordId: rec, digest: envelopeDigest(prefix) });
      return `${prefix}.${signer}.${signedAt}.${sig}`;
    }
    let generation = this.#generation;
    let wrapped = await this.#wrapped(user, true);
    let r;
    try {
      r = await this.#call('seal', { sub: user, wrapped, field, recordId: rec, value });
    } catch (e) {
      if (!(await this.#dropForgotten(user, wrapped, e))) throw e;
      generation = this.#generation;
      wrapped = await this.#wrapped(user, true); // the user is back after forget(): a new key
      r = await this.#call('seal', { sub: user, wrapped, field, recordId: rec, value });
    }
    await this.#after(user, r, generation);
    return r.envelope;
  }

  async #open(user, field, recordId, envelope) {
    const rec = idOf(recordId, 'record id');
    if (envelope === null) return null;
    if (this.#writeOnly.has(field)) throw new VaultError('write_only', { status: 403, detail: `field ${field} is write-only: open it with createSealedReader where its private key lives` });
    const generation = this.#generation;
    const wrapped = await this.#wrapped(user, false);
    if (!wrapped) {
      this.#onEvent({ type: 'vault_open_failed', reason: 'no_key', sub: user, field });
      throw new VaultError('no_key');
    }
    let r;
    try {
      r = await this.#call('open', { sub: user, wrapped, field, recordId: rec, envelope });
    } catch (e) {
      await this.#dropForgotten(user, wrapped, e);
      throw e;
    }
    await this.#after(user, r, generation);
    return r.value;
  }

  /**
   * The key server refused this key as forgotten: a copy cached here, or one another instance was writing (re-wrapped)
   * while forget() ran. Drop it, from the store too if it is still the one there, so that it cannot come back.
   */
  async #dropForgotten(user, wrapped, e) {
    if (!(e instanceof VaultError) || e.reason !== 'key_forgotten') return false;
    this.#cache.delete(user);
    if ((await this.#store.get(user)) === wrapped) await this.#store.delete(user, wrapped);
    return true;
  }

  /** Ask the key server about the key now in the store, and delete that key if it was forgotten. */
  async #dropIfForgotten(user) {
    const wrapped = await this.#store.get(user);
    if (typeof wrapped !== 'string') return;
    try {
      await this.#backend.call('rewrap', { sub: user, wrapped });
    } catch (e) {
      if (e instanceof VaultError && e.reason === 'key_forgotten') await this.#store.delete(user, wrapped);
    }
  }

  /** Store a key the backend re-wrapped under the current KEK, unless forget() ran meanwhile (it would revive the key). */
  async #after(user, r, generation) {
    if (!r.rewrapped || generation !== this.#generation) return;
    await this.#store.replace(user, r.rewrapped);
    // forget() may have run while the store was writing: undo our write if it is still the one in place
    if (generation !== this.#generation && (await this.#store.get(user)) === r.rewrapped) await this.#store.delete(user, r.rewrapped);
    // or in another instance: the key server knows (it would work again after a restart of the key server)
    await this.#dropIfForgotten(user);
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
