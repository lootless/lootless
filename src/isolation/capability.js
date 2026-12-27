// Capability token: a signed grant saying "this request is by user X, for operation Y only, for N seconds".
//
// Two modes. The mode is fixed when the issuer/verifier is created; a token cannot choose the algorithm
// (a different prefix is rejected -> blocks the JWT algorithm-confusion class).
//   - 'hmac'    (v1.hcap.) HMAC-SHA256. When the broker is in the same trust zone (same host) as the issuer.
//                The sandbox holds no key, so tokens are equally unforgeable; cost is a few µs.
//   - 'ed25519' (v1.cap.)  When the broker is a separate service. The verifier holds only the public key, so compromising it cannot mint tokens.
import { generateKeyPairSync, sign, verify, randomUUID, randomBytes, createHmac, timingSafeEqual } from 'node:crypto';
import { positiveInt } from '../ratelimit.js';
import { identity } from '../identity.js';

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
  #keys = []; // newest key first. Only the one previous key is kept, to verify already-issued tokens
  #ttlMs;
  #rotateMs;
  #mode;
  #prefix;

  constructor({ mode = 'hmac', ttlMs = 5_000, rotateMs = 3_600_000 } = {}) {
    this.#mode = checkMode(mode);
    this.#prefix = MODES[mode].prefix;
    this.#ttlMs = positiveInt('capability.ttlMs', ttlMs);
    this.#rotateMs = positiveInt('capability.rotateMs', rotateMs);
    // a capability is meant to live for one request: refuse values that would make tokens effectively permanent
    if (this.#ttlMs > 300_000) throw new TypeError('[lootless] capability.ttlMs must be at most 300000 (5 minutes)');
    if (this.#rotateMs > 7 * 86_400_000) throw new TypeError('[lootless] capability.rotateMs must be at most 7 days');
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

  /** ttlMs: a longer lifetime for one token (a request that may run longer than the default), at most 5 minutes */
  issue({ sub, sid, ops, aud, ttlMs }) {
    if (Date.now() - this.#keys[0].created > this.#rotateMs) this.rotate();
    const key = this.#keys[0];
    const now = Date.now();
    const ttl = Math.min(300_000, Math.max(this.#ttlMs, Number.isFinite(ttlMs) ? ttlMs : 0));
    const payload = { kid: key.kid, sub: identity(sub, 'the user id'), sid: identity(sid, 'the session'), rid: randomUUID(), ops: [...ops], aud, iat: now, exp: now + ttl };
    const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
    const data = Buffer.from(this.#prefix + body);
    const sig = this.#mode === 'hmac' ? hmacSig(key.secret, data) : sign(null, data, key.privateKey);
    return `${this.#prefix}${body}.${sig.toString('base64url')}`;
  }

  /**
   * Verification key list (kid → key).
   * ed25519: public key — harmless if leaked.
   * hmac: secret key — pass only within the same trust zone (the broker). Never send it to a sandbox.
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
  #sweepAt = 10_000;

  constructor(getKeys, { mode = 'hmac', clockSkewMs = 1_000, maxUses = 50 } = {}) {
    this.#getKeys = getKeys;
    this.#mode = checkMode(mode);
    this.#prefix = MODES[mode].prefix;
    if (!Number.isSafeInteger(clockSkewMs) || clockSkewMs < 0 || clockSkewMs > 60_000) throw new TypeError('[lootless] capability.clockSkewMs must be an integer from 0 to 60000');
    this.#skew = clockSkewMs;
    this.#maxUses = positiveInt('capability.maxUses', maxUses);
    if (this.#maxUses > 10_000) throw new TypeError('[lootless] capability.maxUses must be at most 10000');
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

    // reuse limit: cap on the number of calls a single token (rid) can make
    this.#sweep(now);
    const u = this.#uses.get(payload.rid) ?? { n: 0, exp: payload.exp + this.#skew };
    if (++u.n > this.#maxUses) throw new CapabilityError('replay_limit');
    this.#uses.set(payload.rid, u);

    return Object.freeze({ sub: payload.sub, sid: payload.sid, rid: payload.rid, ops: Object.freeze([...payload.ops]) });
  }

  // Live entries cannot be evicted (that would reset a token's use count), so the map is swept in full, but only when it
  // has doubled since the last sweep: amortized O(1) per verification (sweeping on every call past 10,000 made each
  // verification about 20x slower).
  #sweep(now) {
    if (this.#uses.size < this.#sweepAt) return;
    for (const [rid, u] of this.#uses) if (u.exp < now) this.#uses.delete(rid);
    this.#sweepAt = Math.max(10_000, this.#uses.size * 2);
  }
}
