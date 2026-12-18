// HPKE (RFC 9180) against the RFC's own test vectors (Appendix A.1.1: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256,
// AES-128-GCM, base mode). Lootless uses the same code with AES-256-GCM; the vectors pin down the KEM and key schedule.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { seal, open, generateKeyPair, publicKeyOf, _test } from '../src/hpke.js';

const h = (s) => Buffer.from(s.replace(/\s+/g, ''), 'hex');
const V = {
  info: h('4f6465206f6e2061204772656369616e2055726e'),
  pkEm: h('37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431'),
  skEm: h('52c4a758a802cd8b936eceea314432798d5baf2d7e9235dc084ab1b9cfa2f736'),
  pkRm: h('3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d'),
  skRm: h('4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8'),
  shared: h('fe0e18c9f024ce43799ae393c7e8fe8fce9d218875e8227b0187c04e7d2ea1fc'),
  context: h(`00725611c9d98c07c03f60095cd32d400d8347d45ed670
    97bbad50fc56da742d07cb6cffde367bb0565ba28bb02c90744a20f5ef37f3052352
    6106f637abb05449`),
  secret: h('12fff91991e93b48de37e7daddb52981084bd8aa64289c3788471d9a9712f397'),
  key: h('4531685d41d65f03dc48f6b8302c05b0'),
  baseNonce: h('56d890e5accaaf011cff4b7d'),
  pt: h('4265617574792069732074727574682c20747275746820626561757479'),
  aad0: h('436f756e742d30'),
  ct0: h(`f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a9
    6d8770ac83d07bea87e13c512a`),
};

test('RFC 9180 A.1.1: key pairs, encapsulation, and key schedule', () => {
  assert.deepEqual(publicKeyOf(V.skEm), V.pkEm);
  assert.deepEqual(publicKeyOf(V.skRm), V.pkRm);
  const { diffieHellman, createPublicKey } = process.getBuiltinModule('node:crypto');
  const dh = diffieHellman({ privateKey: _test.privateKeyObject(V.skEm), publicKey: createPublicKey(_test.privateKeyObject(V.skRm)) });
  const shared = _test.sharedSecret(dh, Buffer.concat([V.pkEm, V.pkRm]));
  assert.deepEqual(shared, V.shared);
  const ks = _test.keySchedule(shared, V.info, { id: 0x0001, nk: 16 });
  assert.deepEqual(ks.context, V.context);
  assert.deepEqual(ks.secret, V.secret);
  assert.deepEqual(ks.key, V.key);
  assert.deepEqual(ks.baseNonce, V.baseNonce);
});

test('RFC 9180 A.1.1.1: sequence 0 seals to the published ciphertext and opens', () => {
  const { enc, ct } = seal({ publicKey: V.pkRm, info: V.info, aad: V.aad0, plaintext: V.pt, aead: 'aes-128-gcm', ephemeral: V.skEm });
  assert.deepEqual(enc, V.pkEm);
  assert.deepEqual(ct, V.ct0);
  assert.deepEqual(open({ privateKey: V.skRm, enc: V.pkEm, info: V.info, aad: V.aad0, ct: V.ct0, aead: 'aes-128-gcm' }), V.pt);
});

test('AES-256-GCM round trip; wrong key, info, aad, or a flipped bit fail', () => {
  const r = generateKeyPair();
  const other = generateKeyPair();
  const args = { info: Buffer.from('i'), aad: Buffer.from('a') };
  const { enc, ct } = seal({ publicKey: r.publicKey, plaintext: Buffer.from('hello'), ...args });
  assert.equal(open({ privateKey: r.privateKey, enc, ct, ...args }).toString(), 'hello');
  assert.throws(() => open({ privateKey: other.privateKey, enc, ct, ...args }));
  assert.throws(() => open({ privateKey: r.privateKey, enc, ct, info: Buffer.from('j'), aad: args.aad }));
  assert.throws(() => open({ privateKey: r.privateKey, enc, ct, info: args.info, aad: Buffer.from('b') }));
  const bad = Buffer.from(ct);
  bad[0] ^= 1;
  assert.throws(() => open({ privateKey: r.privateKey, enc, ct: bad, ...args }));
  // a low-order (all-zero) public key is refused
  assert.throws(() => seal({ publicKey: Buffer.alloc(32), plaintext: Buffer.from('x'), ...args }));
});
