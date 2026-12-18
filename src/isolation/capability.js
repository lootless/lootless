// Capability 토큰: "이 요청은 사용자 X가, 작업 Y만, N초 동안" 이라는 서명된 권한.
//
// 두 가지 모드. 모드는 발급자/검증자 생성 시 고정되며, 토큰이 알고리즘을 고를 수 없다
// (접두사가 다르면 거부 → JWT 알고리즘 혼동 클래스 차단).
//   - 'hmac'    (v1.hcap.) HMAC-SHA256. 브로커가 발급자와 같은 신뢰 영역(같은 호스트)에 있을 때.
//                샌드박스는 키를 갖지 않으므로 위조 불가라는 성질은 동일하고, 비용은 수 µs.
//   - 'ed25519' (v1.cap.)  브로커가 별도 서비스일 때. 검증자는 공개키만 가지므로 검증자가 털려도 발급 불가.
import { generateKeyPairSync, sign, verify, randomUUID, randomBytes, createHmac, timingSafeEqual } from 'node:crypto';
import { positiveInt } from '../ratelimit.js';

const MODES = {
  hmac: { prefix: 'v1.hcap.' },
  ed25519: { prefix: 'v1.cap.' },
};
const MAX_TOKEN = 4096;

export class CapabilityError extends Error {
  constructor(reason) {
    super(`capability rejected: ${reason}`);
    this.reason = reason;
    this.status = 403;
  }
}

function checkMode(mode) {
  if (!Object.hasOwn(MODES, mode)) throw new TypeError(`[lootless] capability mode must be 'hmac' or 'ed25519' (got ${String(mode)})`);
  return mode;
}

const hmacSig = (key, data) => createHmac('sha256', key).update(data).digest();

export class CapabilityIssuer {
  #keys = []; // 최신 키가 앞. 직전 키는 이미 발급된 토큰 검증을 위해 하나만 유지
  #ttlMs;
  #rotateMs;
  #mode;
  #prefix;

  constructor({ mode = 'hmac', ttlMs = 5_000, rotateMs = 3_600_000 } = {}) {
    this.#mode = checkMode(mode);
    this.#prefix = MODES[mode].prefix;
    this.#ttlMs = positiveInt('capability.ttlMs', ttlMs);
    this.#rotateMs = positiveInt('capability.rotateMs', rotateMs);
    this.rotate();
  }

  get mode() {
    return this.#mode;
  }

  rotate() {
    const kid = randomUUID().slice(0, 8);
    if (this.#mode === 'hmac') {
      this.#keys.unshift({ kid, secret: randomBytes(32), created: Date.now() });
    } else {
      const { privateKey, publicKey } = generateKeyPairSync('ed25519');
      this.#keys.unshift({ kid, privateKey, publicKey, created: Date.now() });
    }
    this.#keys.length = Math.min(this.#keys.length, 2);
  }

  issue({ sub, sid, ops, aud }) {
    if (Date.now() - this.#keys[0].created > this.#rotateMs) this.rotate();
    const key = this.#keys[0];
    const now = Date.now();
    const payload = { kid: key.kid, sub: String(sub), sid: String(sid), rid: randomUUID(), ops: [...ops], aud, iat: now, exp: now + this.#ttlMs };
    const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
    const data = Buffer.from(this.#prefix + body);
    const sig = this.#mode === 'hmac' ? hmacSig(key.secret, data) : sign(null, data, key.privateKey);
    return `${this.#prefix}${body}.${sig.toString('base64url')}`;
  }

  /**
   * 검증 키 목록 (kid → key).
   * ed25519: 공개키 — 유출돼도 무해.
   * hmac: 비밀키 — 반드시 같은 신뢰 영역(브로커)에만 전달. 샌드박스로 보내면 안 된다.
   */
  verificationKeys() {
    return new Map(this.#keys.map((k) => [k.kid, this.#mode === 'hmac' ? k.secret : k.publicKey]));
  }
}

export class CapabilityVerifier {
  #getKeys;
  #skew;
  #maxUses;
  #mode;
  #prefix;
  #uses = new Map(); // rid → { n, exp }

  constructor(getKeys, { mode = 'hmac', clockSkewMs = 1_000, maxUses = 50 } = {}) {
    this.#getKeys = getKeys;
    this.#mode = checkMode(mode);
    this.#prefix = MODES[mode].prefix;
    this.#skew = clockSkewMs;
    this.#maxUses = positiveInt('capability.maxUses', maxUses);
  }

  verify(token, { aud, op }) {
    const prefix = this.#prefix;
    if (typeof token !== 'string' || token.length > MAX_TOKEN || !token.startsWith(prefix)) throw new CapabilityError('malformed');
    const dot = token.lastIndexOf('.');
    const body = token.slice(prefix.length, dot);
    const sig = token.slice(dot + 1);
    if (dot <= prefix.length || body.includes('.') || !sig) throw new CapabilityError('malformed');

    let payload;
    try {
      payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    } catch {
      throw new CapabilityError('malformed');
    }
    const key = this.#getKeys().get(payload?.kid);
    if (!key) throw new CapabilityError('unknown_key');
    const data = Buffer.from(prefix + body);
    const sigBuf = Buffer.from(sig, 'base64url');
    const ok =
      this.#mode === 'hmac'
        ? sigBuf.length === 32 && timingSafeEqual(sigBuf, hmacSig(key, data))
        : verify(null, data, key, sigBuf);
    if (!ok) throw new CapabilityError('bad_signature');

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
