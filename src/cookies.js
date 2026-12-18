import { hmac, safeEqual } from './crypto.js';

const NAME_RE = /^[A-Za-z0-9!#$%&'*+\-.^_`|~]{1,64}$/;
const MAX_COOKIES = 100;

/**
 * 기본값: HttpOnly, Secure, SameSite=Lax, Path=/, __Host- 접두사 (HTTPS일 때).
 * __Host- 접두사는 하위 도메인에서 쿠키를 덮어쓰는 공격(cookie tossing)을 막는다.
 */
export class Cookies {
  #req;
  #res;
  #key;
  #secure;
  #parsed = null;

  constructor(req, res, key, secure) {
    this.#req = req;
    this.#res = res;
    this.#key = key;
    this.#secure = secure;
  }

  #name(name) {
    if (!NAME_RE.test(name)) throw new TypeError(`Invalid cookie name: ${name}`);
    return this.#secure ? `__Host-${name}` : name;
  }

  #all() {
    if (this.#parsed) return this.#parsed;
    this.#parsed = new Map();
    const header = this.#req.headers.cookie ?? '';
    for (const part of header.split(';').slice(0, MAX_COOKIES)) {
      const eq = part.indexOf('=');
      if (eq < 1) continue;
      const k = part.slice(0, eq).trim();
      if (this.#parsed.has(k)) continue; // 첫 번째 값 우선
      try {
        this.#parsed.set(k, decodeURIComponent(part.slice(eq + 1).trim()));
      } catch {
        /* 잘못된 인코딩은 무시 */
      }
    }
    return this.#parsed;
  }

  get(name) {
    return this.#all().get(this.#name(name));
  }

  /** 서명된 쿠키를 읽는다. 위조/변조되었으면 undefined. */
  getSigned(name) {
    const full = this.#name(name);
    const raw = this.#all().get(full);
    if (!raw) return undefined;
    const dot = raw.lastIndexOf('.');
    if (dot < 0) return undefined;
    const value = raw.slice(0, dot);
    return safeEqual(raw.slice(dot + 1), hmac(this.#key, `${full}=${value}`)) ? value : undefined;
  }

  set(name, value, { maxAge, httpOnly = true, sameSite = 'Lax', signed = false } = {}) {
    const full = this.#name(name);
    let v = String(value);
    if (signed) v = `${v}.${hmac(this.#key, `${full}=${v}`)}`;
    if (!['Strict', 'Lax', 'None'].includes(sameSite)) throw new TypeError('sameSite must be Strict, Lax or None');
    if (sameSite === 'None' && !this.#secure) throw new TypeError('SameSite=None requires a secure context');

    const parts = [`${full}=${encodeURIComponent(v)}`, 'Path=/', `SameSite=${sameSite}`];
    if (this.#secure) parts.push('Secure');
    if (httpOnly) parts.push('HttpOnly');
    if (maxAge !== undefined) parts.push(`Max-Age=${Math.floor(maxAge)}`);

    const prev = this.#res.getHeader('Set-Cookie');
    this.#res.setHeader('Set-Cookie', [...(prev ? [].concat(prev) : []), parts.join('; ')]);
    this.#all().set(full, v);
  }

  delete(name) {
    this.set(name, '', { maxAge: 0 });
    this.#all().delete(this.#name(name));
  }
}
