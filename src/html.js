// 자동 이스케이프 + 문맥 인식 가드가 있는 HTML 템플릿.
// 문자열을 그대로 응답에 넣는 경로는 존재하지 않는다: ctx.html()은 SafeHtml만 받는다.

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

/** javascript:, data:, vbscript: 등 위험한 스킴을 '#'으로 바꾼다. 상대 URL은 그대로 통과. */
export function safeUrl(url) {
  const s = String(url).trim();
  return isSafeUrl(s) ? s : '#';
}

function isSafeUrl(url) {
  // 브라우저는 스킴 판별 시 제어문자/공백을 무시하므로 같은 방식으로 정규화해서 검사한다.
  const norm = String(url).replace(/[\u0000-\u0020\u007f-\u009f]/g, '').toLowerCase();
  const m = norm.match(/^([a-z][a-z0-9+.-]*):/);
  return !m || SAFE_SCHEMES.has(m[1]);
}

// ───────────── 문맥 분석: 작은 HTML 토크나이저 ─────────────
// 정규식 휴리스틱 대신 토크나이저 상태로 보간 위치를 판단한다.
// 허용: 텍스트, 따옴표로 감싼 속성값. 그 외 위치(태그·속성 이름, 비인용 값, 주석, script/style 본문)는 전부 거부.
// 템플릿 정적 문자열은 호출 위치마다 동일한 객체이므로 분석 결과를 캐시한다 (렌더링 비용 0).

const S = {
  TEXT: 0, TAG_OPEN: 1, TAG: 2, ATTR_NAME: 3, AFTER_ATTR_NAME: 4, BEFORE_VALUE: 5,
  VALUE_DQ: 6, VALUE_SQ: 7, VALUE_UNQ: 8, COMMENT: 9, BOGUS: 10, RAWTEXT: 11, END_TAG: 12,
};
const RAWTEXT_TAGS = new Set(['script', 'style']);
const URL_ATTRS = new Set([
  'href', 'src', 'action', 'formaction', 'poster', 'cite', 'background', 'xlink:href',
  'data', 'ping', 'manifest', 'codebase', 'longdesc', 'icon', 'usemap', 'archive', 'classid', 'lowsrc', 'dynsrc',
]);
// 값 일부만 검사해서는 안전을 보장할 수 없는 속성: 보간 자체를 금지
const FORBIDDEN_ATTRS = new Set(['style', 'srcdoc', 'srcset', 'imagesrcset']);
const SAFE_URL_PREFIX = /^(?:[/#?]|\.{1,2}\/|https?:\/\/|mailto:|tel:)/i;
const WS = /[\t\n\f\r ]/;

function scan(chunk, st) {
  for (let i = 0; i < chunk.length; i++) {
    const c = chunk[i];
    switch (st.s) {
      case S.TEXT:
        if (c === '<') {
          const next = chunk[i + 1];
          if (chunk.startsWith('!--', i + 1)) { st.s = S.COMMENT; i += 3; }
          else if (next === '!' || next === '?') st.s = S.BOGUS;
          else if (next === '/') st.s = S.END_TAG;
          else if (next === undefined || /[a-zA-Z]/.test(next)) { st.s = S.TAG_OPEN; st.tag = ''; }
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
        break;
      case S.BOGUS:
      case S.END_TAG:
        if (c === '>') st.s = S.TEXT;
        break;
      case S.RAWTEXT:
        if (c === '<' && chunk.slice(i + 1, i + 2 + st.tag.length).toLowerCase() === `/${st.tag}`) st.s = S.END_TAG;
        break;
    }
  }
}

function closeTag(st) {
  st.s = RAWTEXT_TAGS.has(st.tag) ? S.RAWTEXT : S.TEXT;
}

function holeContext(st, nextChunk) {
  switch (st.s) {
    case S.TEXT:
      return { kind: 'text' };
    case S.VALUE_DQ:
    case S.VALUE_SQ: {
      const attr = st.attr;
      if (attr.startsWith('on')) throw new TypeError('html: interpolation into on* event handler attributes is forbidden.');
      if (FORBIDDEN_ATTRS.has(attr)) throw new TypeError(`html: interpolation into the "${attr}" attribute is forbidden.`);
      if (!URL_ATTRS.has(attr)) return { kind: 'attr' };
      const quote = st.s === S.VALUE_DQ ? '"' : "'";
      const end = nextChunk.indexOf(quote);
      if (end === -1) throw new TypeError(`html: a URL attribute ("${attr}") may contain only one interpolation.`);
      const prefix = st.val;
      return { kind: 'url', prefix, suffix: nextChunk.slice(0, end), prefixSafe: SAFE_URL_PREFIX.test(prefix) };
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
      const st = { s: S.TEXT, tag: '', attr: '', val: '' };
      const holes = [];
      for (let i = 0; i < strings.length; i++) {
        scan(strings[i], st);
        if (i < strings.length - 1) holes.push(holeContext(st, strings[i + 1]));
      }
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
  const raw = String(value);
  if (ctx.prefixSafe) return escapeHtml(raw); // 고정 접두사("/", "https://" 등)가 스킴을 이미 결정함
  if (isSafeUrl(ctx.prefix + raw + ctx.suffix)) return escapeHtml(raw);
  if (ctx.prefix === '') return '#';
  throw new TypeError('html: unsafe URL produced by interpolation.');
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
  return escapeHtml(value);
}

export function html(strings, ...values) {
  if (!Array.isArray(strings) || !Array.isArray(strings.raw)) {
    throw new TypeError('html must be used as a tagged template: html`<p>${value}</p>`');
  }
  const holes = analyze(strings);
  let out = strings[0];
  for (let i = 0; i < values.length; i++) {
    const ctx = holes[i];
    if (ctx.kind === 'url') out += renderUrl(values[i], ctx);
    else if (ctx.kind === 'attr' && values[i] instanceof SafeHtml) {
      // 속성값 안에서는 SafeHtml도 다시 이스케이프한다 (마크업이 속성을 깨지 못하게)
      out += escapeHtml(values[i].toString());
    } else out += render(values[i], ctx.kind);
    out += strings[i + 1];
  }
  return new SafeHtml(TOKEN, out);
}

/** 신뢰할 수 있는 HTML을 이스케이프 없이 삽입. 이름 그대로 위험하다. */
export function unsafeRaw(markup) {
  return new SafeHtml(TOKEN, String(markup));
}

/** JSON을 </script> 탈출 없이 안전하게 직렬화. */
export function safeJsonStringify(data) {
  return JSON.stringify(data)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

/** 페이지에 데이터를 넘기는 안전한 방법: <script type="application/json"> (실행되지 않음) */
export function jsonScript(id, data) {
  return new SafeHtml(TOKEN, `<script type="application/json" id="${escapeHtml(id)}">${safeJsonStringify(data)}</script>`);
}
