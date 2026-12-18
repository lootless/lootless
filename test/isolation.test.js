// 프로세스 등급 격리: 공통 공격 스위트 + capability 토큰 단위 테스트.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { CapabilityIssuer, CapabilityVerifier } from '../src/isolation/index.js';
import { defineAttackSuite, HANDLERS } from './attack-suite.js';

defineAttackSuite({
  tier: 'process',
  makePool: (iso, logs) => iso.pool({ module: HANDLERS, size: 2, timeoutMs: 3_000, log: (l) => logs.push(l) }),
  offHeapBombContained: false,
});

for (const mode of ['hmac', 'ed25519']) {
  test(`capability(${mode}): 만료·재사용 한도·다른 audience·키 교체·변조`, async () => {
    const issuer = new CapabilityIssuer({ mode, ttlMs: 50 });
    const verifier = new CapabilityVerifier(() => issuer.verificationKeys(), { mode, clockSkewMs: 0, maxUses: 2 });
    const tok = issuer.issue({ sub: 1, sid: '1', ops: ['a'], aud: 'data-broker' });
    assert.equal(verifier.verify(tok, { aud: 'data-broker', op: 'a' }).sub, '1');
    assert.throws(() => verifier.verify(tok, { aud: 'key-broker', op: 'a' }), /wrong_audience/);
    assert.throws(() => verifier.verify(tok, { aud: 'data-broker', op: 'b' }), /op_not_granted/);
    verifier.verify(tok, { aud: 'data-broker', op: 'a' });
    assert.throws(() => verifier.verify(tok, { aud: 'data-broker', op: 'a' }), /replay_limit/);
    // 서명 1비트 변조
    const tampered = tok.slice(0, -2) + (tok.at(-2) === 'A' ? 'B' : 'A') + tok.at(-1);
    assert.throws(() => verifier.verify(tampered, { aud: 'data-broker', op: 'a' }), /bad_signature|replay_limit/);
    const tok2 = issuer.issue({ sub: 1, sid: '1', ops: ['a'], aud: 'data-broker' });
    await new Promise((r) => setTimeout(r, 80));
    assert.throws(() => verifier.verify(tok2, { aud: 'data-broker', op: 'a' }), /expired/);
    // 키 교체: 직전 키 토큰은 유효, 두 번 교체되면 무효. 다른 발급자의 키로는 무효.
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

test('capability: 모드는 검증자가 고정한다 (토큰이 알고리즘을 고를 수 없음)', () => {
  const h = new CapabilityIssuer({ mode: 'hmac' });
  const e = new CapabilityIssuer({ mode: 'ed25519' });
  const vh = new CapabilityVerifier(() => h.verificationKeys(), { mode: 'hmac' });
  const ve = new CapabilityVerifier(() => e.verificationKeys(), { mode: 'ed25519' });
  const ht = h.issue({ sub: 1, sid: '1', ops: ['a'], aud: 'x' });
  const et = e.issue({ sub: 1, sid: '1', ops: ['a'], aud: 'x' });
  assert.ok(ht.startsWith('v1.hcap.') && et.startsWith('v1.cap.'));
  assert.throws(() => vh.verify(et, { aud: 'x', op: 'a' }), /malformed/);
  assert.throws(() => ve.verify(ht, { aud: 'x', op: 'a' }), /malformed/);
  // 접두사만 바꿔 다른 모드로 위장해도 실패
  assert.throws(() => vh.verify(et.replace('v1.cap.', 'v1.hcap.'), { aud: 'x', op: 'a' }), /unknown_key|bad_signature/);
  assert.throws(() => new CapabilityIssuer({ mode: 'none' }), /mode must be/);
});

