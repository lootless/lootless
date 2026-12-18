import { HttpError } from './errors.js';

const DANGEROUS_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const utf8 = new TextDecoder('utf-8', { fatal: true });

export async function readBody(req, limit) {
  const declared = Number(req.headers['content-length']);
  if (Number.isFinite(declared) && declared > limit) throw new HttpError(413, 'Payload too large');
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > limit) throw new HttpError(413, 'Payload too large');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

/** 쿼리/폼: 반복된 키는 배열로 모은다 (검증기에서 중복 파라미터로 거부됨) */
export function paramsToObject(params, maxParams) {
  const out = {};
  let n = 0;
  for (const [k, v] of params) {
    if (++n > maxParams) throw new HttpError(400, 'Too many parameters');
    if (DANGEROUS_KEYS.has(k)) continue;
    if (Object.hasOwn(out, k)) out[k] = [].concat(out[k], v);
    else out[k] = v;
  }
  return out;
}

export function parseBody(buf, contentType, maxParams) {
  if (buf.length === 0) return {};
  const type = String(contentType ?? '').split(';')[0].trim().toLowerCase();
  let text;
  try {
    text = utf8.decode(buf);
  } catch {
    throw new HttpError(400, 'Body is not valid UTF-8');
  }
  if (type === 'application/json') {
    try {
      // prototype pollution 방지: 위험한 키는 파싱 단계에서 제거
      return JSON.parse(text, (k, v) => (DANGEROUS_KEYS.has(k) ? undefined : v));
    } catch {
      throw new HttpError(400, 'Malformed JSON');
    }
  }
  if (type === 'application/x-www-form-urlencoded') {
    return paramsToObject(new URLSearchParams(text), maxParams);
  }
  throw new HttpError(415, 'Unsupported content type (use application/json or application/x-www-form-urlencoded)');
}
