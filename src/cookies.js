import { hmac, safeEqual } from './crypto.js';

const NAME_RE = /^[A-Za-z0-9!#$%&'*+\-.^_`|~]{1,64}$/;
const MAX_COOKIES = 100;

// Spaces and tabs only, as RFC 6265 says. String.prototype.trim also drops other whitespace (a no-break space, a BOM),
// which a browser keeps as part of the name: "\u00a0__Host-sid", set by a sibling subdomain (the browser does not see
// the __Host- prefix), was read as __Host-sid.
function trimSpace(s) {
  let a = 0;
  let b = s.length;
  while (a < b && (s[a] === ' ' || s[a] === '\t')) a++;
  while (b > a && (s[b - 1] === ' ' || s[b - 1] === '\t')) b--;
  return s.slice(a, b);
}

/**
 * Defaults: HttpOnly, Secure, SameSite=Lax, Path=/, __Host- prefix (over HTTPS).
 * The __Host- prefix prevents subdomains from overwriting the cookie (cookie tossing).
 */
export class Cookies {
  #req;
  #res;
  #key;
  #secure;
  #domain;
  #parsed = null;

  /**
   * domain: optional parent domain shared by subdomains (app option cookieDomain). __Host- forbids a Domain
   * attribute, so shared cookies use the __Secure- prefix instead. That gives up protection against cookie
   * tossing from sibling subdomains: every subdomain of that domain must be trusted.
   */
  constructor(req, res, key, secure, domain = null) {
    this.#req = req;
    this.#res = res;
    this.#key = key;
    this.#secure = secure;
    this.#domain = domain;
  }

  #name(name) {
    if (!NAME_RE.test(name)) throw new TypeError(`Invalid cookie name: ${name}`);
    if (!this.#secure) return name;
    return this.#domain ? `__Secure-${name}` : `__Host-${name}`;
  }

  #all() {
    if (this.#parsed) return this.#parsed;
    this.#parsed = new Map();
    const header = this.#req.headers.cookie ?? '';
    for (const part of header.split(';').slice(0, MAX_COOKIES)) {
      const eq = part.indexOf('=');
      if (eq < 1) continue;
      const k = trimSpace(part.slice(0, eq));
      if (this.#parsed.has(k)) continue; // first value wins
      try {
        this.#parsed.set(k, decodeURIComponent(trimSpace(part.slice(eq + 1))));
      } catch {
        /* ignore invalid encoding */
      }
    }
    return this.#parsed;
  }

  get(name) {
    return this.#all().get(this.#name(name));
  }

  /** Read a signed cookie. undefined if forged or tampered with. */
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

    if (!v.isWellFormed()) throw new TypeError('cookie value contains a lone surrogate (not valid UTF-16) and cannot be encoded');
    const parts = [`${full}=${encodeURIComponent(v)}`, 'Path=/', `SameSite=${sameSite}`];
    if (this.#domain) parts.push(`Domain=${this.#domain}`);
    if (this.#secure) parts.push('Secure');
    if (httpOnly) parts.push('HttpOnly');
    if (maxAge !== undefined) {
      if (!Number.isFinite(maxAge)) throw new TypeError('cookie maxAge must be a finite number of seconds');
      // browsers cap cookie lifetimes at 400 days; more is almost always milliseconds passed as seconds
      if (maxAge > 400 * 24 * 3600) throw new TypeError(`cookie maxAge is in seconds; ${maxAge} is over 400 days (milliseconds?)`);
      parts.push(`Max-Age=${Math.floor(maxAge)}`);
    }

    const prev = this.#res.getHeader('Set-Cookie');
    this.#res.setHeader('Set-Cookie', [...(prev ? [].concat(prev) : []), parts.join('; ')]);
    this.#all().set(full, v);
  }

  delete(name) {
    this.set(name, '', { maxAge: 0 });
    this.#all().delete(this.#name(name));
  }
}
