// Strict multipart/form-data parser for file uploads. Zero dependencies.
//
// Design lessons from public multipart CVEs:
// - multer: unhandled exceptions crashed the process → every malformed input here is an HttpError (400/413/415).
// - python-multipart, Rack, Starlette: unbounded parsers and regex on attacker input → linear Buffer.indexOf scanning,
//   hard caps on parts, headers, header bytes, fields, and files; no regex runs on large input.
// - Rails Active Storage (client content_type trusted → parser confusion → RCE) → the client's Content-Type is ignored;
//   the type comes from magic bytes and must be in the route's allow-list.
// - Struts/Tomcat upload traversal (client file name used in a path) → files get a server-generated id; the client
//   name is kept only as sanitized metadata and must never be used as a path.
import { isUtf8 } from 'node:buffer';
import { createHash, randomUUID } from 'node:crypto';
import { HttpError } from './errors.js';

const BOUNDARY = /^[0-9A-Za-z'()+_,\-./:=? ]{0,69}[0-9A-Za-z'()+_,\-./:=?]$/;
const FIELD_NAME = /^[A-Za-z0-9_.\-[\]]{1,100}$/;
const DANGEROUS_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const MAX_HEADER_BYTES = 1024;
const MAX_HEADER_LINES = 8;
const utf8 = new TextDecoder('utf-8', { fatal: true });

const bytes = (s) => [...s].map((c) => c.charCodeAt(0));
const SIGNATURES = [
  ['image/png', 0, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]],
  ['image/jpeg', 0, [0xff, 0xd8, 0xff]],
  ['image/gif', 0, bytes('GIF87a')],
  ['image/gif', 0, bytes('GIF89a')],
  ['application/pdf', 0, bytes('%PDF-')],
  ['application/zip', 0, [0x50, 0x4b, 0x03, 0x04]],
];

/** Types that can be allowed on upload routes (anything else fails at startup). */
export const UPLOAD_TYPES = new Set(['image/png', 'image/jpeg', 'image/gif', 'image/webp', 'application/pdf', 'application/zip', 'text/plain']);

/** Content type from magic bytes. The client's Content-Type header is never consulted. */
export function sniff(buf) {
  for (const [type, offset, sig] of SIGNATURES) {
    if (buf.length >= offset + sig.length && sig.every((b, i) => buf[offset + i] === b)) return type;
  }
  if (buf.length >= 12 && buf.toString('latin1', 0, 4) === 'RIFF' && buf.toString('latin1', 8, 12) === 'WEBP') return 'image/webp';
  if (!buf.includes(0)) {
    try {
      if (isUtf8(buf)) return 'text/plain'; // validates without building a string (about 10x faster on large files)
    } catch {
      /* not text */
    }
  }
  return 'application/octet-stream';
}

/** Split "a; b=1; c=\"x;y\"" on semicolons outside quotes. Short header values only (≤ MAX_HEADER_BYTES). */
function splitParams(value) {
  const out = [];
  let cur = '';
  let quoted = false;
  for (let i = 0; i < value.length; i++) {
    const c = value[i];
    if (c === '"' && value[i - 1] !== '\\') quoted = !quoted;
    if (c === ';' && !quoted) {
      out.push(cur.trim());
      cur = '';
    } else cur += c;
  }
  if (quoted) throw new HttpError(400, 'Malformed multipart header');
  out.push(cur.trim());
  return out;
}

/** charset'lang'percent-encoded (RFC 5987); UTF-8 only. null if it cannot be decoded. */
function decodeExtValue(v) {
  const m = /^utf-8'[^']*'(.*)$/i.exec(v);
  if (!m) return null;
  try {
    return decodeURIComponent(m[1]);
  } catch {
    return null;
  }
}

function parseParams(parts) {
  const params = new Map();
  for (const p of parts) {
    const eq = p.indexOf('=');
    if (eq < 1) throw new HttpError(400, 'Malformed multipart header');
    const key = p.slice(0, eq).trim().toLowerCase();
    let val = p.slice(eq + 1).trim();
    if (val.startsWith('"')) {
      if (!val.endsWith('"') || val.length < 2) throw new HttpError(400, 'Malformed multipart header');
      val = val.slice(1, -1).replace(/\\(.)/g, '$1');
    }
    if (params.has(key)) throw new HttpError(400, 'Duplicate multipart parameter');
    params.set(key, val);
  }
  return params;
}

export function parseBoundary(contentType) {
  const [type, ...rest] = splitParams(String(contentType ?? ''));
  if (type.toLowerCase() !== 'multipart/form-data') throw new HttpError(415, 'Upload routes accept multipart/form-data only');
  const boundary = parseParams(rest).get('boundary');
  if (!boundary || !BOUNDARY.test(boundary)) throw new HttpError(400, 'Invalid multipart boundary');
  return boundary;
}

function sanitizeClientName(name) {
  const base = name.split(/[\\/]/).pop() ?? '';
  return base.replace(/[\x00-\x1f\x7f]/g, '').slice(0, 200);
}

/**
 * @returns {{ fields: object, files: Array<{field, id, type, size, sha256, clientName, data: Buffer}> }}
 */
export function parseMultipart(buf, boundary, { types, maxFiles, maxFileBytes, maxFields, maxFieldBytes = 64 * 1024 }) {
  const delim = Buffer.from(`--${boundary}`);
  const next = Buffer.from(`\r\n--${boundary}`);
  if (buf.length < delim.length || !buf.subarray(0, delim.length).equals(delim)) throw new HttpError(400, 'Malformed multipart body');
  const fields = {};
  const files = [];
  let fieldCount = 0;
  let empty = 0;
  let pos = delim.length;

  for (;;) {
    if (buf[pos] === 0x2d && buf[pos + 1] === 0x2d) {
      // closing delimiter: only an optional CRLF may follow
      const rest = buf.subarray(pos + 2);
      if (rest.length > 2 || (rest.length && rest.toString('latin1') !== '\r\n'.slice(0, rest.length))) throw new HttpError(400, 'Malformed multipart body');
      break;
    }
    if (buf[pos] !== 0x0d || buf[pos + 1] !== 0x0a) throw new HttpError(400, 'Malformed multipart body');
    pos += 2;

    const headerEnd = buf.indexOf('\r\n\r\n', pos, 'latin1');
    if (headerEnd === -1 || headerEnd - pos > MAX_HEADER_BYTES) throw new HttpError(400, 'Malformed multipart headers');
    let headerText;
    try {
      headerText = utf8.decode(buf.subarray(pos, headerEnd));
    } catch {
      throw new HttpError(400, 'Malformed multipart headers');
    }
    const lines = headerText.split('\r\n');
    if (lines.length > MAX_HEADER_LINES) throw new HttpError(400, 'Too many multipart headers');
    const headers = new Map();
    for (const line of lines) {
      const colon = line.indexOf(':');
      if (colon < 1) throw new HttpError(400, 'Malformed multipart headers');
      const name = line.slice(0, colon).trim().toLowerCase();
      if (headers.has(name)) throw new HttpError(400, 'Duplicate multipart header');
      headers.set(name, line.slice(colon + 1).trim());
    }
    const cd = headers.get('content-disposition');
    if (!cd) throw new HttpError(400, 'Missing Content-Disposition');
    const [kind, ...cdParams] = splitParams(cd);
    if (kind.toLowerCase() !== 'form-data') throw new HttpError(400, 'Malformed Content-Disposition');
    const params = parseParams(cdParams);
    const name = params.get('name');
    if (!name || !FIELD_NAME.test(name) || DANGEROUS_KEYS.has(name)) throw new HttpError(400, 'Invalid field name');

    const bodyStart = headerEnd + 4;
    const end = buf.indexOf(next, bodyStart);
    if (end === -1) throw new HttpError(400, 'Unterminated multipart body');
    const content = buf.subarray(bodyStart, end);
    pos = end + next.length;

    // filename*=UTF-8''... (RFC 5987, sent by some clients for non-ASCII names) marks a file part as filename= does
    const hasName = params.has('filename') || params.has('filename*');
    const clientName = params.has('filename*') ? decodeExtValue(params.get('filename*')) ?? params.get('filename') ?? '' : params.get('filename');
    // browsers send an empty <input type=file> as filename="" with no content: nothing was chosen
    if (hasName && clientName === '' && content.length === 0) {
      if (++empty > maxFiles + maxFields) throw new HttpError(413, 'Too many files');
      continue;
    }
    if (hasName) {
      if (files.length >= maxFiles) throw new HttpError(413, 'Too many files');
      if (content.length > maxFileBytes) throw new HttpError(413, 'File too large');
      const type = sniff(content);
      if (!types.has(type)) throw new HttpError(415, 'File type not allowed');
      const data = Buffer.from(content); // copy: detach from the request buffer
      files.push(Object.freeze({
        field: name,
        id: randomUUID(),
        type,
        size: data.length,
        sha256: createHash('sha256').update(data).digest('hex'),
        clientName: sanitizeClientName(clientName),
        data,
      }));
    } else {
      if (++fieldCount > maxFields) throw new HttpError(413, 'Too many fields');
      if (content.length > maxFieldBytes) throw new HttpError(413, 'Field too large');
      let value;
      try {
        value = utf8.decode(content);
      } catch {
        throw new HttpError(400, 'Field is not valid UTF-8');
      }
      if (Object.hasOwn(fields, name)) fields[name] = [].concat(fields[name], value);
      else fields[name] = value;
    }
  }
  return { fields, files: Object.freeze(files) };
}
