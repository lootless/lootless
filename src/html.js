// HTML templates with auto-escaping and context-aware guards.
// There is no path that puts a raw string into the response: ctx.html() only accepts SafeHtml.

const TOKEN = Symbol('lootless.safehtml');
const ESC = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '`': '&#96;' };

export class SafeHtml {
  #value;
  constructor(token, value) {
    if (token !== TOKEN) throw new TypeError('SafeHtml cannot be constructed directly. Use html`...` or unsafeRaw().');
    this.#value = value;
  }
  toString() { return this.#value; }
}

export const isSafeHtml = (v) => v instanceof SafeHtml;

export function escapeHtml(value) {
  return String(value).replace(/[&<>"'`]/g, (c) => ESC[c]);
}

const SAFE_SCHEMES = new Set(['http', 'https', 'mailto', 'tel']);

/** Replace dangerous schemes such as javascript:, data:, vbscript: with '#'. Relative URLs pass through unchanged. */
export function safeUrl(url) {
  const s = String(url).trim();
  return isSafeUrl(s) ? s : '#';
}

function isSafeUrl(url) {
  // Browsers ignore control characters/whitespace when detecting the scheme, so normalize the same way before checking.
  const norm = String(url).replace(/[\u0000-\u0020\u007f-\u009f]/g, '').toLowerCase();
  const m = norm.match(/^([a-z][a-z0-9+.-]*):/);
  return !m || SAFE_SCHEMES.has(m[1]);
}

// ───────────── Context analysis: a small HTML tokenizer ─────────────
// Determine the interpolation position from tokenizer state instead of regex heuristics.
// Allowed: text and quoted attribute values. Every other position (tag/attribute names, unquoted values, comments, script/style bodies) is rejected.
// Template static strings are the same object per call site, so the analysis is cached (zero rendering cost).

const S = {
  TEXT: 0, TAG_OPEN: 1, TAG: 2, ATTR_NAME: 3, AFTER_ATTR_NAME: 4, BEFORE_VALUE: 5,
  VALUE_DQ: 6, VALUE_SQ: 7, VALUE_UNQ: 8, COMMENT: 9, BOGUS: 10, RAWTEXT: 11, RCDATA: 12,
};
// Elements whose content browsers do not parse as markup (WHATWG tokenizer). Holes inside RAWTEXT are rejected; RCDATA
// (textarea, title) takes escaped text. noscript is RAWTEXT when scripting is enabled; plaintext never ends.
const RAWTEXT_TAGS = new Set(['script', 'style', 'xmp', 'iframe', 'noembed', 'noframes', 'noscript', 'plaintext']);
const RCDATA_TAGS = new Set(['textarea', 'title']);
const TAG_STATES = new Set([1, 2, 3, 4, 5, 6, 7, 8]);
const URL_ATTRS = new Set([
  'href', 'src', 'action', 'formaction', 'poster', 'cite', 'background', 'xlink:href',
  'data', 'ping', 'manifest', 'codebase', 'longdesc', 'icon', 'usemap', 'archive', 'classid', 'lowsrc', 'dynsrc',
]);
// Attributes whose safety cannot be ensured by checking part of the value: interpolation is forbidden outright
const FORBIDDEN_ATTRS = new Set(['style', 'srcdoc', 'srcset', 'imagesrcset']);
// SMIL: these set another attribute, which may be a link's href
const ANIMATION_VALUES = new Set(['to', 'from', 'by', 'values']);
const isAnimation = (tag) => tag === 'set' || tag.startsWith('animate');
// &amp; is what an "&" in a URL is written as; any other stands for a character that is not seen here
const CHAR_REF = /&(?:#(?:\d|x[0-9a-f])|(?!amp;)[a-z][a-z0-9]*;)/i;
const REF_BEGUN = /&[#0-9a-z]*$/i; // the value could complete it
const SAFE_URL_PREFIX = /^(?:[/#?]|\.{1,2}\/|https?:\/\/|mailto:|tel:)/i;
const WS = /[\t\n\f\r ]/;

function scan(chunk, st) {
  for (let i = 0; i < chunk.length; i++) {
    const c = chunk[i];
    switch (st.s) {
      case S.TEXT:
        if (c === '<') {
          const next = chunk[i + 1];
          if (chunk.startsWith('!--', i + 1)) {
            i += 3;
            // abrupt comment ends: <!--> and <!--->
            if (chunk[i + 1] === '>') i += 1;
            else if (chunk.startsWith('->', i + 1)) i += 2;
            else st.s = S.COMMENT;
          } else if (next === '!' || next === '?') st.s = S.BOGUS;
          else if (next === '/') {
            const after = chunk[i + 2];
            // end tags are tokenized like start tags (quoted attribute values included); holes inside them are rejected
            if (after === undefined || /[a-zA-Z]/.test(after)) { st.s = S.TAG_OPEN; st.tag = ''; st.isEnd = true; i += 1; }
            else if (after === '>') i += 2;
            else st.s = S.BOGUS;
          } else if (next === undefined || /[a-zA-Z]/.test(next)) { st.s = S.TAG_OPEN; st.tag = ''; st.isEnd = false; }
        }
        break;
      case S.TAG_OPEN:
        if (WS.test(c) || c === '/') st.s = S.TAG;
        else if (c === '>') closeTag(st);
        else st.tag += c.toLowerCase();
        break;
      case S.TAG:
        if (c === '>') closeTag(st);
        else if (!WS.test(c) && c !== '/') { st.s = S.ATTR_NAME; st.attr = c.toLowerCase(); }
        break;
      case S.ATTR_NAME:
        if (WS.test(c)) st.s = S.AFTER_ATTR_NAME;
        else if (c === '=') st.s = S.BEFORE_VALUE;
        else if (c === '>') closeTag(st);
        else if (c === '/') st.s = S.TAG;
        else st.attr += c.toLowerCase();
        break;
      case S.AFTER_ATTR_NAME:
        if (c === '=') st.s = S.BEFORE_VALUE;
        else if (c === '>') closeTag(st);
        else if (c === '/') st.s = S.TAG; // as browsers: in <a download /href="..."> the attribute is href
        else if (!WS.test(c)) { st.s = S.ATTR_NAME; st.attr = c.toLowerCase(); }
        break;
      case S.BEFORE_VALUE:
        if (c === '"') { st.s = S.VALUE_DQ; st.val = ''; }
        else if (c === "'") { st.s = S.VALUE_SQ; st.val = ''; }
        else if (c === '>') closeTag(st);
        else if (!WS.test(c)) st.s = S.VALUE_UNQ;
        break;
      case S.VALUE_DQ:
      case S.VALUE_SQ:
        if (c === (st.s === S.VALUE_DQ ? '"' : "'")) st.s = S.TAG;
        else st.val += c;
        break;
      case S.VALUE_UNQ:
        if (WS.test(c)) st.s = S.TAG;
        else if (c === '>') closeTag(st);
        break;
      case S.COMMENT:
        if (chunk.startsWith('-->', i)) { st.s = S.TEXT; i += 2; }
        else if (chunk.startsWith('--!>', i)) { st.s = S.TEXT; i += 3; }
        break;
      case S.BOGUS:
        if (c === '>') st.s = S.TEXT;
        break;
      case S.RAWTEXT:
      case S.RCDATA: {
        // the matching end tag must be followed by whitespace, '/' or '>' (</scriptx does not end a script)
        if (st.tag === 'script' && chunk.startsWith('-->', i)) st.scriptComment = false;
        if (c !== '<' || st.tag === 'plaintext') break;
        if (/[a-z/!?]/i.test(chunk[i + 1] ?? 'a')) st.markup = true;
        // "<!--" then "<script" inside a script puts the browser in the double-escaped state, where the next </script>
        // does not end the script: where the script really ends is then unclear, so such templates are refused
        // (tracked across holes: the flag lives in the scanner state)
        if (st.tag === 'script') {
          if (chunk.startsWith('<!--', i)) st.scriptComment = true;
          else if (st.scriptComment && /^<script[\s/>]/i.test(chunk.slice(i, i + 8))) {
            throw new TypeError('html: "<!--" followed by "<script" inside a script is not supported (the browser would not end the script where it appears to end)');
          }
        }
        const end = i + 2 + st.tag.length;
        if (chunk.slice(i + 1, end).toLowerCase() === `/${st.tag}` && end < chunk.length && (WS.test(chunk[end]) || chunk[end] === '/' || chunk[end] === '>')) {
          st.s = S.TAG;
          st.isEnd = true;
          st.scriptComment = false;
          st.markup = false;
          i = end - 1;
        }
        break;
      }
    }
  }
}

function closeTag(st) {
  if (st.isEnd) st.s = S.TEXT;
  else st.s = RAWTEXT_TAGS.has(st.tag) ? S.RAWTEXT : RCDATA_TAGS.has(st.tag) ? S.RCDATA : S.TEXT;
  st.isEnd = false;
}

function holeContext(st, nextChunk) {
  if (st.isEnd && TAG_STATES.has(st.s)) throw new TypeError('html: interpolation inside end tags is forbidden.');
  switch (st.s) {
    case S.RCDATA:
      // inside svg, browsers read what is in <title> as markup, not text: a value after "<img onerror=" would be code
      if (st.markup) throw new TypeError(`html: interpolation after markup inside <${st.tag}> is forbidden (write "<" there as &lt;).`);
      return { kind: 'text' };
    case S.TEXT:
      return { kind: 'text' };
    case S.VALUE_DQ:
    case S.VALUE_SQ: {
      const attr = st.attr;
      if (attr.startsWith('on')) throw new TypeError('html: interpolation into on* event handler attributes is forbidden.');
      if (FORBIDDEN_ATTRS.has(attr)) throw new TypeError(`html: interpolation into the "${attr}" attribute is forbidden.`);
      if (isAnimation(st.tag)) {
        if (attr === 'attributename') throw new TypeError(`html: interpolation into attributeName of <${st.tag}> is forbidden.`);
        if (ANIMATION_VALUES.has(attr)) {
          const after = nextChunk.split(st.s === S.VALUE_DQ ? '"' : "'", 1)[0];
          if (after.includes(':') || CHAR_REF.test(after)) throw new TypeError(`html: ":" or a character reference after an interpolation in "${attr}" of <${st.tag}> is forbidden.`);
          return { kind: 'animation' };
        }
      }
      if (!URL_ATTRS.has(attr)) return { kind: 'attr' };
      const quote = st.s === S.VALUE_DQ ? '"' : "'";
      const end = nextChunk.indexOf(quote);
      if (end === -1) throw new TypeError(`html: a URL attribute ("${attr}") may contain only one interpolation.`);
      const prefix = st.val;
      const suffix = nextChunk.slice(0, end);
      const prefixSafe = SAFE_URL_PREFIX.test(prefix);
      // where the scheme and host are decided, a character reference is read by the browser and not by the checks here
      const decided = prefix.split(/\?|(?<!&)#/, 1)[0];
      if (CHAR_REF.test(decided) || (decided === prefix && REF_BEGUN.test(prefix)) || (!prefixSafe && CHAR_REF.test(suffix))) {
        throw new TypeError(`html: write the URL in "${attr}" without character references (&#47;, &colon;) next to an interpolation, and "&" before one as &amp;.`);
      }
      return { kind: 'url', prefix, suffix, prefixSafe };
    }
    case S.RAWTEXT:
      throw new TypeError(`html: interpolation inside <${st.tag}> is forbidden. Pass data with jsonScript() instead.`);
    case S.BEFORE_VALUE:
    case S.VALUE_UNQ:
      throw new TypeError('html: attribute values containing interpolations must be quoted.');
    case S.COMMENT:
    case S.BOGUS:
      throw new TypeError('html: interpolation inside comments or <! > declarations is forbidden.');
    default:
      throw new TypeError('html: interpolation into tag or attribute names is forbidden.');
  }
}

const planCache = new WeakMap();

function analyze(strings) {
  let plan = planCache.get(strings);
  if (!plan) {
    try {
      const st = { s: S.TEXT, tag: '', attr: '', val: '', isEnd: false };
      const holes = [];
      for (let i = 0; i < strings.length; i++) {
        scan(strings[i], st);
        if (i < strings.length - 1) holes.push(holeContext(st, strings[i + 1]));
      }
      // a piece that ends inside a tag, a comment, or a script would decide the context of what comes after it elsewhere
      if (st.s !== S.TEXT) throw new TypeError(`html: the template ends inside ${st.s === S.RAWTEXT || st.s === S.RCDATA ? `<${st.tag}>` : st.s === S.COMMENT || st.s === S.BOGUS ? 'a comment or declaration' : 'a tag'}. Write the whole element in one template.`);
      plan = { holes };
    } catch (error) {
      plan = { error };
    }
    planCache.set(strings, plan);
  }
  if (plan.error) throw plan.error;
  return plan.holes;
}

function renderUrl(value, ctx) {
  if (value === null || value === undefined || value === false) return '';
  if (typeof value === 'object' && !(value instanceof URL) && !(value instanceof SafeHtml)) {
    throw new TypeError('html: URL attributes accept strings or URL objects only.');
  }
  let raw = String(value);
  if (ctx.prefix.trim() === '/') {
    // "/" and "/host" make "//host", another site; browsers read "\\" as "/" there, and drop tabs and line breaks
    raw = raw.replace(/[\t\n\r]/g, '').replace(/^[/\\]/, (c) => encodeURIComponent(c));
  }
  if (ctx.prefixSafe) return escapeHtml(raw); // a fixed prefix ("/", "https://", etc.) already determines the scheme
  if (isSafeUrl(ctx.prefix + raw + ctx.suffix)) return escapeHtml(raw);
  if (ctx.prefix === '') return '#';
  throw new TypeError('html: unsafe URL produced by interpolation.');
}

/** A value an SVG animation gives to another attribute: numbers, colors, paths, but nothing that could be a URL's scheme. */
function renderAnimation(value) {
  const text = value === null || value === undefined || value === false ? '' : String(value);
  if (text.includes(':')) throw new TypeError('html: a value of an SVG animation (to, from, by, values) may not contain ":".');
  return escapeHtml(text);
}

/** Inside attribute values, SafeHtml is escaped again, including inside arrays, so markup cannot leave the attribute. */
function renderAttr(value) {
  if (value instanceof SafeHtml) return escapeHtml(value.toString());
  if (Array.isArray(value)) return value.map(renderAttr).join('');
  return render(value, 'attr');
}

function render(value, mode) {
  if (value === null || value === undefined || value === false) return '';
  if (value instanceof SafeHtml) return value.toString();
  if (Array.isArray(value)) return value.map((v) => render(v, 'text')).join('');
  if (typeof value === 'function' || (typeof value === 'object' && typeof value.then === 'function')) {
    throw new TypeError('html: cannot interpolate a function or Promise (did you forget await?).');
  }
  if (typeof value === 'object' && Object.getPrototypeOf(value) === Object.prototype) {
    throw new TypeError('html: cannot interpolate a plain object. Convert it explicitly.');
  }
  // class instances, Maps, Sets, null-prototype objects... would render as "[object Map]"
  if (typeof value === 'object' && value !== null && /^\[object [^\]]*\]$/.test(stringOf(value))) {
    throw new TypeError('html: cannot interpolate an object without a string form. Convert it explicitly.');
  }
  return escapeHtml(value);
}

const stringOf = (v) => {
  try {
    return String(v);
  } catch {
    return '[object]';
  }
};

export function html(strings, ...values) {
  if (!Array.isArray(strings) || !Array.isArray(strings.raw)) {
    throw new TypeError('html must be used as a tagged template: html`<p>${value}</p>`');
  }
  const holes = analyze(strings);
  let out = strings[0];
  for (let i = 0; i < values.length; i++) {
    const ctx = holes[i];
    if (ctx.kind === 'url') out += renderUrl(values[i], ctx);
    else if (ctx.kind === 'attr') out += renderAttr(values[i]);
    else if (ctx.kind === 'animation') out += renderAnimation(values[i]);
    else out += render(values[i], ctx.kind);
    out += strings[i + 1];
  }
  return new SafeHtml(TOKEN, out);
}

/** Insert trusted HTML without escaping. Dangerous, as the name says. */
export function unsafeRaw(markup) {
  return new SafeHtml(TOKEN, String(markup));
}

/** Serialize JSON safely, without </script> breakout. */
export function safeJsonStringify(data) {
  return (JSON.stringify(data) ?? 'null') // undefined (and functions) as null, like a handler returning nothing
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

/** Safe way to pass data to the page: <script type="application/json"> (not executed) */
export function jsonScript(id, data) {
  return new SafeHtml(TOKEN, `<script type="application/json" id="${escapeHtml(id)}">${safeJsonStringify(data)}</script>`);
}
