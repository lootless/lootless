// Capability 토큰: "이 요청은 사용자 X가, 작업 Y만, N초 동안" 이라는 서명된 권한.
// 알고리즘은 Ed25519 하나로 고정한다 (토큰이 알고리즘을 고르지 않음 → JWT 알고리즘 혼동 클래스 차단).
// 개인키는 발급자(엣지)만 가진다. 샌드박스와 브로커는 공개키로 검증만 한다.
import { generateKeyPairSync, sign, verify, randomUUID } from 'node:crypto';
import { positiveInt } from '../ratelimit.js';

const PREFIX = 'v1.cap.';
const MAX_TOKEN = 4096;

export class CapabilityError extends Error {
  constructor(reason) {
    super(`capability rejected: ${reason}`);
    this.reason = reason;
    this.status = 403;
  }
}

export class CapabilityIssuer {
  #keys = []; // 최신 키가 앞. 직전 키는 검증용으로만 잠시 유지
  #ttlMs;
  #rotateMs;

  constructor({ ttlMs = 5_000, rotateMs = 3_600_000 } = {}) {
    this.#ttlMs = positiveInt('capability.ttlMs', ttlMs);
    this.#rotateMs = positiveInt('capability.rotateMs', rotateMs);
    this.rotate();
  }

  /** 새 서명키 생성. 직전 키는 이미 발급된 토큰 검증을 위해 하나만 남긴다. */
  rotate() {
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    this.#keys.unshift({ kid: randomUUID().slice(0, 8), privateKey, publicKey, created: Date.now() });
    this.#keys.length = Math.min(this.#keys.length, 2);
  }

  issue({ sub, sid, ops, aud }) {
    if (Date.now() - this.#keys[0].created > this.#rotateMs) this.rotate();
    const key = this.#keys[0];
    const now = Date.now();
    const payload = { kid: key.kid, sub: String(sub), sid: String(sid), rid: randomUUID(), ops: [...ops], aud, iat: now, exp: now + this.#ttlMs };
    const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
    const sig = sign(null, Buffer.from(PREFIX + body), key.privateKey).toString('base64url');
    return `${PREFIX}${body}.${sig}`;
  }

  /** 검증자에게 넘기는 공개키 목록 (kid → KeyObject). 공개키는 유출돼도 무해하다. */
  publicKeys() {
    return new Map(this.#keys.map((k) => [k.kid, k.publicKey]));
  }
}

export class CapabilityVerifier {
  #getKeys;
  #skew;
  #maxUses;
  #uses = new Map(); // rid → { n, exp }

  constructor(getPublicKeys, { clockSkewMs = 1_000, maxUses = 50 } = {}) {
    this.#getKeys = getPublicKeys;
    this.#skew = clockSkewMs;
    this.#maxUses = positiveInt('capability.maxUses', maxUses);
  }

  verify(token, { aud, op }) {
    if (typeof token !== 'string' || token.length > MAX_TOKEN || !token.startsWith(PREFIX)) throw new CapabilityError('malformed');
    const dot = token.lastIndexOf('.');
    const body = token.slice(PREFIX.length, dot);
    const sig = token.slice(dot + 1);
    if (dot <= PREFIX.length || body.includes('.') || !sig) throw new CapabilityError('malformed');

    let payload;
    try {
      payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    } catch {
      throw new CapabilityError('malformed');
    }
    const key = this.#getKeys().get(payload?.kid);
    if (!key) throw new CapabilityError('unknown_key');
    if (!verify(null, Buffer.from(PREFIX + body), key, Buffer.from(sig, 'base64url'))) throw new CapabilityError('bad_signature');

    const now = Date.now();
    if (payload.aud !== aud) throw new CapabilityError('wrong_audience');
    if (!(payload.exp + this.#skew >= now) || payload.iat - this.#skew > now) throw new CapabilityError('expired');
    if (!Array.isArray(payload.ops) || !payload.ops.includes(op)) throw new CapabilityError('op_not_granted');

    // 재사용 제한: 한 토큰(rid)으로 할 수 있는 호출 수에 상한
    this.#sweep(now);
    const u = this.#uses.get(payload.rid) ?? { n: 0, exp: payload.exp + this.#skew };
    if (++u.n > this.#maxUses) throw new CapabilityError('replay_limit');
    this.#uses.set(payload.rid, u);

    return Object.freeze({ sub: payload.sub, sid: payload.sid, rid: payload.rid, ops: Object.freeze([...payload.ops]) });
  }

  #sweep(now) {
    if (this.#uses.size < 10_000) return;
    for (const [rid, u] of this.#uses) if (u.exp < now) this.#uses.delete(rid);
  }
}
