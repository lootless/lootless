import { createHmac, hkdfSync, randomBytes, timingSafeEqual } from 'node:crypto';

/** 마스터 시크릿에서 용도별 하위 키를 분리 (키 재사용 방지) */
export function deriveKey(secret, purpose) {
  return Buffer.from(hkdfSync('sha256', secret, Buffer.alloc(0), `lootless:${purpose}`, 32));
}

export function hmac(key, data) {
  return createHmac('sha256', key).update(data).digest('base64url');
}

export function safeEqual(a, b) {
  const ba = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  return ba.length === bb.length && timingSafeEqual(ba, bb);
}

export function randomToken(bytes = 24) {
  return randomBytes(bytes).toString('base64url');
}

export function resolveSecret(secret, dev, logger) {
  if (secret === undefined || secret === null || secret === '') {
    if (!dev) throw new Error('[lootless] `secret` is required outside development (>= 32 bytes, e.g. `openssl rand -base64 48`).');
    logger.warn?.('[lootless] no secret configured; using a random one (sessions reset on restart).');
    return randomBytes(48);
  }
  const buf = Buffer.isBuffer(secret) ? secret : Buffer.from(String(secret));
  if (buf.length < 32) throw new Error('[lootless] `secret` must be at least 32 bytes.');
  return buf;
}
