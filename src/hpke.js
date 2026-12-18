// HPKE (RFC 9180), base mode, single-shot: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-GCM.
// Built from Node's crypto only; checked against the RFC's test vectors (test/hpke.test.js).
// Used by Vault's write-only fields: the app seals to a public key and cannot open what it sealed.
import { createCipheriv, createDecipheriv, createHmac, createPrivateKey, createPublicKey, diffieHellman, generateKeyPairSync } from 'node:crypto';

const KEM_ID = 0x0020;
const KDF_ID = 0x0001;
export const AEADS = {
  'aes-128-gcm': { id: 0x0001, nk: 16 },
  'aes-256-gcm': { id: 0x0002, nk: 32 },
};
const NN = 12;
const NT = 16;
const VERSION = Buffer.from('HPKE-v1');
const PKCS8_X25519 = Buffer.from('302e020100300506032b656e04220420', 'hex');
const SPKI_X25519 = Buffer.from('302a300506032b656e032100', 'hex');

const i2osp = (n, len) => {
  const b = Buffer.alloc(len);
  b.writeUIntBE(n, 0, len);
  return b;
};
const cat = (...parts) => Buffer.concat(parts.map((p) => (typeof p === 'string' ? Buffer.from(p) : p)));

function extract(salt, ikm) {
  return createHmac('sha256', salt.length ? salt : Buffer.alloc(32)).update(ikm).digest();
}

function expand(prk, info, length) {
  const out = [];
  let t = Buffer.alloc(0);
  for (let i = 1; Buffer.concat(out).length < length; i++) {
    t = createHmac('sha256', prk).update(cat(t, info, Buffer.from([i]))).digest();
    out.push(t);
  }
  return Buffer.concat(out).subarray(0, length);
}

const labeledExtract = (suite, salt, label, ikm) => extract(salt, cat(VERSION, suite, label, ikm));
const labeledExpand = (suite, prk, label, info, length) => expand(prk, cat(i2osp(length, 2), VERSION, suite, label, info), length);

const KEM_SUITE = cat('KEM', i2osp(KEM_ID, 2));

function privateKeyObject(sk) {
  return createPrivateKey({ key: cat(PKCS8_X25519, sk), format: 'der', type: 'pkcs8' });
}

function publicKeyObject(pk) {
  if (!Buffer.isBuffer(pk) || pk.length !== 32) throw new TypeError('[lootless] X25519 public key must be 32 bytes');
  return createPublicKey({ key: cat(SPKI_X25519, pk), format: 'der', type: 'spki' });
}

const rawPublic = (keyObject) => Buffer.from(keyObject.export({ format: 'jwk' }).x, 'base64url');

function sharedSecret(dh, kemContext) {
  // RFC 9180 §7.1.4: an all-zero X25519 result means a low-order public key
  if (dh.every((b) => b === 0)) throw new Error('invalid public key');
  const eaePrk = labeledExtract(KEM_SUITE, Buffer.alloc(0), 'eae_prk', dh);
  return labeledExpand(KEM_SUITE, eaePrk, 'shared_secret', kemContext, 32);
}

function keySchedule(shared, info, aead) {
  const suite = cat('HPKE', i2osp(KEM_ID, 2), i2osp(KDF_ID, 2), i2osp(aead.id, 2));
  const pskIdHash = labeledExtract(suite, Buffer.alloc(0), 'psk_id_hash', Buffer.alloc(0));
  const infoHash = labeledExtract(suite, Buffer.alloc(0), 'info_hash', info);
  const context = cat(Buffer.from([0x00]), pskIdHash, infoHash); // mode_base
  const secret = labeledExtract(suite, shared, 'secret', Buffer.alloc(0)); // psk = ''
  return {
    context,
    secret,
    key: labeledExpand(suite, secret, 'key', context, aead.nk),
    baseNonce: labeledExpand(suite, secret, 'base_nonce', context, NN),
  };
}

/** { publicKey, privateKey }: raw 32-byte X25519 keys */
export function generateKeyPair() {
  const { publicKey, privateKey } = generateKeyPairSync('x25519');
  return { publicKey: rawPublic(publicKey), privateKey: Buffer.from(privateKey.export({ format: 'jwk' }).d, 'base64url') };
}

/** Public key of a raw private key */
export function publicKeyOf(sk) {
  return rawPublic(createPublicKey(privateKeyObject(sk)));
}

/**
 * Single-shot seal (sequence number 0). Returns { enc, ct }. `ephemeral` is for test vectors only.
 * @internal ephemeral
 */
export function seal({ publicKey, info, aad, plaintext, aead = 'aes-256-gcm', ephemeral }) {
  const suite = AEADS[aead];
  const pkR = publicKeyObject(publicKey);
  const skE = ephemeral ? privateKeyObject(ephemeral) : generateKeyPairSync('x25519').privateKey;
  const enc = rawPublic(createPublicKey(skE));
  const shared = sharedSecret(diffieHellman({ privateKey: skE, publicKey: pkR }), cat(enc, publicKey));
  const { key, baseNonce } = keySchedule(shared, info, suite);
  const c = createCipheriv(aead, key, baseNonce, { authTagLength: NT });
  c.setAAD(aad);
  return { enc, ct: Buffer.concat([c.update(plaintext), c.final(), c.getAuthTag()]) };
}

/** Single-shot open. Throws on any failure. */
export function open({ privateKey, enc, info, aad, ct, aead = 'aes-256-gcm' }) {
  const suite = AEADS[aead];
  if (!Buffer.isBuffer(enc) || enc.length !== 32 || !Buffer.isBuffer(ct) || ct.length < NT) throw new Error('malformed');
  const skR = privateKeyObject(privateKey);
  const shared = sharedSecret(diffieHellman({ privateKey: skR, publicKey: publicKeyObject(enc) }), cat(enc, rawPublic(createPublicKey(skR))));
  const { key, baseNonce } = keySchedule(shared, info, suite);
  const d = createDecipheriv(aead, key, baseNonce, { authTagLength: NT });
  d.setAAD(aad);
  d.setAuthTag(ct.subarray(ct.length - NT));
  return Buffer.concat([d.update(ct.subarray(0, ct.length - NT)), d.final()]);
}

/** Internals exposed for the RFC 9180 test vectors. */
export const _test = { sharedSecret, keySchedule, privateKeyObject, rawPublic };
