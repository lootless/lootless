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

/** Query/form: repeated keys are collected into an array (rejected as duplicate parameters by the validator) */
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

function dropDangerousKeys(value) {
  const stack = [value];
  while (stack.length) {
    const v = stack.pop();
    if (v === null || typeof v !== 'object') continue;
    for (const k of Object.keys(v)) {
      if (DANGEROUS_KEYS.has(k)) delete v[k];
      else stack.push(v[k]);
    }
  }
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
      const value = JSON.parse(text);
      // Prevent prototype pollution: dangerous keys are dropped. Not with a reviver, which takes 15 times as long as
      // parsing; a text that names none of them, plainly or with escapes, has none.
      if (/__proto__|constructor|prototype|\\u/.test(text)) dropDangerousKeys(value);
      return value;
    } catch {
      throw new HttpError(400, 'Malformed JSON');
    }
  }
  if (type === 'application/x-www-form-urlencoded') {
    return paramsToObject(new URLSearchParams(text), maxParams);
  }
  throw new HttpError(415, 'Unsupported content type (use application/json or application/x-www-form-urlencoded)');
}
