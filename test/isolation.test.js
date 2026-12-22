// Process tier isolation: shared attack suite + capability token unit tests.
import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { CapabilityIssuer, CapabilityVerifier, createIsolation } from '../src/isolation/index.js';
import { defineAttackSuite, HANDLERS } from './attack-suite.js';

defineAttackSuite({
  tier: 'process',
  makePool: (iso, logs) => iso.pool({ module: HANDLERS, size: 2, timeoutMs: 3_000, log: (l) => logs.push(l) }),
  makeTransformer: (iso, logs) => iso.transformer({ tier: 'process', module: HANDLERS, size: 2, timeoutMs: 3_000, log: (l) => logs.push(l) }),
  offHeapBombContained: false,
});

for (const mode of ['hmac', 'ed25519']) {
  test(`capability(${mode}): expiry, reuse limit, other audience, key rotation, tampering`, async () => {
    // 400ms: long enough that a loaded machine does not expire the token before the first checks (50ms did, under load)
    const issuer = new CapabilityIssuer({ mode, ttlMs: 400 });
    const verifier = new CapabilityVerifier(() => issuer.verificationKeys(), { mode, clockSkewMs: 0, maxUses: 2 });
    const tok = issuer.issue({ sub: 1, sid: '1', ops: ['a'], aud: 'data-broker' });
    assert.equal(verifier.verify(tok, { aud: 'data-broker', op: 'a' }).sub, '1');
    assert.throws(() => verifier.verify(tok, { aud: 'key-broker', op: 'a' }), /wrong_audience/);
    assert.throws(() => verifier.verify(tok, { aud: 'data-broker', op: 'b' }), /op_not_granted/);
    verifier.verify(tok, { aud: 'data-broker', op: 'a' });
    assert.throws(() => verifier.verify(tok, { aud: 'data-broker', op: 'a' }), /replay_limit/);
    // flip one bit of the signature
    const tampered = tok.slice(0, -2) + (tok.at(-2) === 'A' ? 'B' : 'A') + tok.at(-1);
    assert.throws(() => verifier.verify(tampered, { aud: 'data-broker', op: 'a' }), /bad_signature|replay_limit/);
    const tok2 = issuer.issue({ sub: 1, sid: '1', ops: ['a'], aud: 'data-broker' });
    await new Promise((r) => setTimeout(r, 500));
    assert.throws(() => verifier.verify(tok2, { aud: 'data-broker', op: 'a' }), /expired/);
    // key rotation: tokens from the previous key stay valid, invalid after two rotations. Invalid with another issuer's key.
    const other = new CapabilityVerifier(() => issuer.verificationKeys(), { mode });
    const old = new CapabilityIssuer({ mode, ttlMs: 60_000 });
    const oldTok = old.issue({ sub: 1, sid: '1', ops: ['a'], aud: 'x' });
    const v3 = new CapabilityVerifier(() => old.verificationKeys(), { mode });
    old.rotate();
    assert.equal(v3.verify(oldTok, { aud: 'x', op: 'a' }).sub, '1');
    old.rotate();
    assert.throws(() => v3.verify(oldTok, { aud: 'x', op: 'a' }), /unknown_key/);
    assert.throws(() => other.verify(oldTok, { aud: 'x', op: 'a' }), /unknown_key/);
  });
}

test('capability: the verifier fixes the mode (a token cannot choose its algorithm)', () => {
  const h = new CapabilityIssuer({ mode: 'hmac' });
  const e = new CapabilityIssuer({ mode: 'ed25519' });
  const vh = new CapabilityVerifier(() => h.verificationKeys(), { mode: 'hmac' });
  const ve = new CapabilityVerifier(() => e.verificationKeys(), { mode: 'ed25519' });
  const ht = h.issue({ sub: 1, sid: '1', ops: ['a'], aud: 'x' });
  const et = e.issue({ sub: 1, sid: '1', ops: ['a'], aud: 'x' });
  assert.ok(ht.startsWith('v1.hcap.') && et.startsWith('v1.cap.'));
  assert.throws(() => vh.verify(et, { aud: 'x', op: 'a' }), /malformed/);
  assert.throws(() => ve.verify(ht, { aud: 'x', op: 'a' }), /malformed/);
  // disguising as another mode by changing only the prefix also fails
  assert.throws(() => vh.verify(et.replace('v1.cap.', 'v1.hcap.'), { aud: 'x', op: 'a' }), /unknown_key|bad_signature/);
  assert.throws(() => new CapabilityIssuer({ mode: 'none' }), /mode must be/);
});


// Found by an internal audit (2026-12-18): a sandbox released while a request was still running (fresh routes under
// concurrency) was marked retiring and then never killed, so processes accumulated.
describe('[process] sandbox lifecycle', () => {
  test('a session released while its sandbox starts: the request that waits is answered, then the sandbox is killed', async () => {
    const iso = createIsolation({ env: 'test' });
    const pool = iso.pool({ module: HANDLERS, size: 0, timeoutMs: 5_000, log: () => {} });
    const gone = async () => {
      for (let i = 0; i < 100 && pool.stats.total > 0; i++) await new Promise((r) => setTimeout(r, 50));
      assert.deepEqual(pool.stats, { idle: 0, assigned: 0, total: 0 });
    };
    try {
      const ask = (code) => pool.run({ user: { id: 1 }, session: 's', handler: 'rce', ops: [], request: { body: { code } } });
      const waiting = [ask('return 1;'), ask('return 2;')];
      pool.release('s');
      assert.deepEqual(await Promise.all(waiting), [1, 2]);
      await gone();
      // a request that is never sent (too large) does not leave the released sandbox running
      const tooLarge = ask('x'.repeat(20 * 2 ** 20));
      pool.release('s');
      await assert.rejects(tooLarge, { status: 413 });
      await gone();
    } finally {
      await iso.close();
    }
  });

  test('a sandbox released while busy is killed after its last request', async () => {
    const iso = createIsolation({ env: 'test' });
    const pool = iso.pool({ module: HANDLERS, size: 1, timeoutMs: 5_000, log: () => {} });
    try {
      await pool.warm();
      for (let i = 0; i < 3; i++) {
        const session = `fresh-${i}`;
        const busy = pool.run({ user: { id: 1 }, session, handler: 'rce', ops: [], request: { body: { code: 'await new Promise((r) => setTimeout(r, 200)); return 1;' } } });
        await new Promise((r) => setTimeout(r, 50));
        pool.release(session); // what fresh routes do after each request
        assert.equal(await busy, 1);
      }
      await new Promise((r) => setTimeout(r, 500));
      assert.ok(pool.stats.total <= 2, `sandbox processes left running: ${JSON.stringify(pool.stats)}`);
    } finally {
      await iso.close();
    }
  });
});
