// The HTML of a template a user wrote (renderString), reduced to allowed tags and attributes.
//
// The input is read once and new HTML is written from what was understood; nothing of the input's markup is copied.
// What can be written is small on purpose, so that a browser reads it as it was meant, wherever it is put as content:
// - "<" is only ever the start of a tag in ELEMENTS below, or of its end tag, and every attribute is in double quotes.
//   Elements whose content browsers read by other rules (script, style, textarea, title, noscript, template, svg,
//   math, select, ...) are not in ELEMENTS and no option adds them: those rules are how sanitized HTML has turned into
//   other HTML when it was parsed again (mutation XSS).
// - tags are balanced, and table parts and list items only come inside a table or list of the template's own: a
//   stray </div> or <td> would leave the element that the page put the template in.
// - an attribute is one of a few with a rule for its value. No event handler, style, id, or name (a form's or the
//   document's properties are looked up by them), and no data-* (which scripts of the page may act on).
// Reading takes time in proportion to the input.

const EMPTY = new Set(['br', 'hr', 'img', 'wbr', 'col']);
const GLOBAL_ATTRIBUTES = ['title', 'lang', 'dir', 'class'];
/** The elements that can be allowed, and the attributes each can have besides the global ones. */
const ELEMENTS = {
  a: ['href'], abbr: [], address: [], article: [], aside: [], b: [], bdi: [], blockquote: ['cite'], br: [], caption: [], cite: [], code: [],
  col: ['span'], colgroup: ['span'], dd: [], del: ['cite', 'datetime'], details: ['open'], dfn: [], div: [], dl: [], dt: [], em: [], figcaption: [],
  figure: [], footer: [], h1: [], h2: [], h3: [], h4: [], h5: [], h6: [], header: [], hr: [], i: [], img: ['src', 'alt', 'width', 'height', 'loading'],
  ins: ['cite', 'datetime'], kbd: [], li: ['value'], main: [], mark: [], nav: [], ol: ['start', 'reversed'], p: [], pre: [], q: ['cite'], s: [], samp: [],
  section: [], small: [], span: [], strong: [], sub: [], summary: [], sup: [], table: [], tbody: [], td: ['colspan', 'rowspan'], tfoot: [],
  th: ['colspan', 'rowspan', 'scope'], thead: [], time: ['datetime'], tr: [], u: [], ul: [], var: [], wbr: [],
};
/** Dropped with everything in them: their content is code, or is not text of the page. Others lose their tags only. */
const DROPPED = new Set(['script', 'style', 'template', 'title', 'textarea', 'select', 'svg', 'math', 'object', 'iframe', 'noscript', 'noembed', 'noframes', 'xmp', 'plaintext', 'audio', 'video', 'canvas']);
/** Of those, what browsers read as text up to the first end tag, so that tags inside do not count. */
const RAW = new Set(['script', 'style', 'title', 'textarea', 'iframe', 'noscript', 'noembed', 'noframes', 'xmp', 'plaintext']);
/** In these alone, "/>" ends an element. */
const FOREIGN = new Set(['svg', 'math']);
const MAX_DEPTH = 100;

const integer = (max) => (v) => (/^\d{1,7}$/.test(v.trim()) && Number(v) <= max ? String(Number(v)) : null);
const oneOf = (...values) => (v) => (values.includes(v.trim().toLowerCase()) ? v.trim().toLowerCase() : null);
const flag = () => '';
/** A size as browsers read it: "10", "10px" (as 10), "50%". */
const dimension = (v) => {
  const m = /^(\d{1,5})(?:\.\d{0,9})?(%|[a-z]{0,9})$/i.exec(v.trim());
  return m && Number(m[1]) <= 10_000 ? `${Number(m[1])}${m[2] === '%' ? '%' : ''}` : null;
};
/** A URL whose scheme is one of these, or none (relative). The value is the attribute's, entities decoded. */
const url = (...schemes) => (v) => {
  // browsers drop tabs and line breaks anywhere in a URL, and controls and spaces around it
  let clean = v.replace(/[\t\n\r]/g, '');
  let from = 0;
  let to = clean.length;
  while (from < to && clean.charCodeAt(from) <= 32) from++;
  while (to > from && clean.charCodeAt(to - 1) <= 32) to--; // not /[\0-\x20]+$/, which is quadratic
  // Chromium on Windows reads \\host\share and C|/dir as file: URLs, whatever the page's own scheme is
  clean = clean.slice(from, to).replace(/^[^?#]*/, (path) => path.replaceAll('\\', '/').replaceAll('|', '%7C'));
  if (/[\0-\x1f\x7f]/.test(clean)) return null;
  const scheme = /^([^/?#]*?):/.exec(clean);
  return !scheme || schemes.includes(scheme[1].toLowerCase()) ? clean : null;
};
/** Attributes whose value is a rule's; the rest (title, alt, class, ...) are text. */
const RULES = {
  href: url('http', 'https', 'mailto', 'tel'),
  src: url('http', 'https'),
  cite: url('http', 'https'),
  width: dimension,
  height: dimension,
  span: integer(1000),
  colspan: integer(1000),
  rowspan: integer(1000),
  start: integer(9_999_999),
  value: integer(9_999_999),
  scope: oneOf('row', 'col', 'rowgroup', 'colgroup'),
  dir: oneOf('ltr', 'rtl', 'auto'),
  loading: oneOf('lazy', 'eager'),
  open: flag,
  reversed: flag,
};

/** What renderString allows unless it is told otherwise: text, headings, lists, tables, links, and images. */
export const USER_HTML = Object.freeze({
  tags: Object.freeze(Object.fromEntries(Object.entries({
    a: ['href', 'title'], abbr: ['title'], b: [], blockquote: ['cite'], br: [], caption: [], cite: [], code: [], col: ['span'], colgroup: ['span'], dd: [], del: [], details: ['open'],
    div: [], dl: [], dt: [], em: [], figcaption: [], figure: [], h1: [], h2: [], h3: [], h4: [], h5: [], h6: [], hr: [], i: [], img: ['src', 'alt', 'title', 'width', 'height', 'loading'],
    ins: [], kbd: [], li: ['value'], mark: [], ol: ['start', 'reversed'], p: [], pre: [], q: ['cite'], s: [], samp: [], small: [], span: [], strong: [], sub: [], summary: [], sup: [],
    table: [], tbody: [], td: ['colspan', 'rowspan'], tfoot: [], th: ['colspan', 'rowspan', 'scope'], thead: [], time: ['datetime'], tr: [], u: [], ul: [], var: [], wbr: [],
  }).map(([tag, attributes]) => [tag, Object.freeze([...attributes, 'lang', 'dir'])]))),
});

/** Check an `html` option: 'any', or { tags: { p: [], a: ['href'] } }. Returns it as plain data, or null for 'any'. */
export function htmlOption(option, where) {
  if (option === undefined) option = USER_HTML;
  if (option === 'any') return null;
  // own properties, each read once: what is checked is what is used, and nothing comes from a prototype
  const given = option !== null && typeof option === 'object' ? { ...option } : {};
  if (!Object.hasOwn(given, 'tags') || given.tags === null || typeof given.tags !== 'object' || Array.isArray(given.tags)) {
    throw new TypeError(`[lootless] ${where}: html must be 'any' (the author's markup, scripts included) or { tags: { p: [], a: ['href'] } }`);
  }
  for (const k of Object.keys(given)) if (k !== 'tags') throw new TypeError(`[lootless] ${where}: unknown option html.${k} (known: tags)`);
  const tags = {};
  for (const [tag, list] of Object.entries(given.tags)) {
    if (!Object.hasOwn(ELEMENTS, tag)) throw new TypeError(`[lootless] ${where}: html.tags.${tag} cannot be allowed (possible: ${Object.keys(ELEMENTS).join(', ')})`);
    const possible = [...ELEMENTS[tag], ...GLOBAL_ATTRIBUTES];
    if (!Array.isArray(list)) throw new TypeError(`[lootless] ${where}: html.tags.${tag} must be an array of attributes (possible: ${possible.join(', ')})`);
    const attributes = [...list];
    for (const a of attributes) if (!possible.includes(a)) throw new TypeError(`[lootless] ${where}: the attribute ${JSON.stringify(a)} cannot be allowed on ${tag} (possible: ${possible.join(', ')})`);
    tags[tag] = attributes;
  }
  // text in a table can only be in a cell: without these there is nowhere to put it
  if (tags.table && !(tags.tr && tags.td)) throw new TypeError(`[lootless] ${where}: html.tags.table needs tr and td allowed too`);
  return { tags };
}

// ── Writing ──

const ESCAPES = { '<': '&lt;', '>': '&gt;', '"': '&quot;', '&': '&amp;' };
// controls that HTML does not allow; browsers replace or drop them
const CONTROLS = /[\0-\x08\x0b\x0c\x0e-\x1f\x7f]/g;
/** Text and text attributes keep their character references ("&eacute;"): "&" starts nothing but one. */
const TEXT = /[<>"]/g;
/** A value that was decoded: "&" is itself. */
const VALUE = /[<>"&]/g;
/** Longer than any URL or number needs to be; a value with a rule is dropped past it. */
const MAX_VALUE = 32 * 1024;
const PIECE = 8 * 1024;

const NAMED = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" };
/** What browsers make of &#128; to &#159;. */
const C1 = '\u20ac\x81\u201a\u0192\u201e\u2026\u2020\u2021\u02c6\u2030\u0160\u2039\u0152\x8d\u017d\x8f\x90\u2018\u2019\u201c\u201d\u2022\u2013\u2014\u02dc\u2122\u0161\u203a\u0153\x9d\u017e\u0178';
/**
 * A value whose rule needs the characters, not their references. Only the references above are decoded: the rest is
 * written out with "&" escaped, so a browser reads "&colon;" as those seven characters, as this did. As in browsers,
 * a name without its ";" is no reference before "=", a letter, or a digit: "?a=1&lt=2" has a parameter lt.
 */
function decode(s) {
  return s.replace(/&(?:#(\d+);?|#[xX]([0-9a-fA-F]+);?|(amp|lt|gt|quot|AMP|LT|GT|QUOT)(?:;|(?![=a-zA-Z0-9]))|(apos);)/g, (all, dec, hex, name, apos) => {
    if (name || apos) return NAMED[(name ?? apos).toLowerCase()];
    const code = dec ? parseInt(dec, 10) : parseInt(hex, 16);
    if (code >= 128 && code <= 159) return C1[code - 128];
    return code === 0 || code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff) ? '\ufffd' : String.fromCodePoint(code);
  });
}

// ── Which open elements a start tag closes, or needs ──

const BLOCKS = new Set(['address', 'article', 'aside', 'blockquote', 'details', 'div', 'dl', 'figcaption', 'figure', 'footer', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'header', 'hr', 'main', 'nav', 'ol', 'p', 'pre', 'section', 'summary', 'table', 'ul', 'li', 'dd', 'dt']);
const HEADINGS = new Set(['h1', 'h2', 'h3', 'h4', 'h5', 'h6']);
const SECTIONS = ['thead', 'tbody', 'tfoot', 'caption', 'colgroup'];
/** tag → [the elements it ends, the elements one of which it must be in (the search for both stops there)] */
const PLACE = {
  li: [['li'], ['ul', 'ol']],
  dt: [['dt', 'dd'], ['dl']],
  dd: [['dt', 'dd'], ['dl']],
  col: [['caption'], ['colgroup', 'table']],
  tr: [['tr', 'td', 'th', 'caption', 'colgroup'], ['table', 'thead', 'tbody', 'tfoot']],
  td: [['td', 'th'], ['tr']],
  th: [['td', 'th'], ['tr']],
};
for (const tag of SECTIONS) PLACE[tag] = [[...SECTIONS, 'tr', 'td', 'th'], ['table']];
/** Only parts of a table may be directly in these. Other content gets a cell (browsers move it out, before the table). */
const TABLE_PARTS = new Set(['table', 'thead', 'tbody', 'tfoot', 'tr', 'colgroup']);

const LISTED = new Set(['li', 'dt', 'dd']);

const SPACE = /[\t\n\f\r ]/;
const isLetter = (c) => (c >= 65 && c <= 90) || (c >= 97 && c <= 122);

const lists = new WeakMap(); // what htmlOption returned → the same as a Map of Sets

/** The HTML with only the allowed tags and attributes (allowed: what htmlOption returned). */
export function filterHtml(input, allowed, { maxLength = Infinity } = {}) {
  let tags = lists.get(allowed);
  if (!tags) lists.set(allowed, (tags = new Map(Object.entries(allowed.tags).map(([tag, attributes]) => [tag, new Set(attributes)]))));
  const out = [];
  let length = 0;
  const open = []; // the names of the open elements, all written
  const write = (s) => {
    length += s.length;
    if (length > maxLength) throw new RangeError('the HTML is too long');
    out.push(s);
  };
  /** Escaped, in pieces: an escape for each of a million characters at once takes more memory than the worker has. */
  const escape = (s, what) => {
    let escaped = '';
    for (let i = 0; i < s.length; i += PIECE) {
      escaped += s.slice(i, i + PIECE).replace(CONTROLS, '').replace(what, (c) => ESCAPES[c]);
      if (length + escaped.length > maxLength) throw new RangeError('the HTML is too long');
    }
    return escaped;
  };
  const tooDeep = new Map(); // start tags dropped at MAX_DEPTH, whose end tags are dropped too
  const closeTo = (depth) => {
    while (open.length > depth) write(`</${open.pop()}>`);
  };
  /** The index of the innermost open element that is one of `names`, not looking past one of `until`; -1 if none. */
  const inside = (names, until = []) => {
    for (let i = open.length - 1; i >= 0; i--) {
      if (names.includes(open[i])) return i;
      if (until.includes(open[i])) return -1;
    }
    return -1;
  };
  const CELLS = ['td', 'th', 'caption'];

  const NONE = new Map();
  /** In a table but not in a cell: opens one. */
  const cell = () => {
    if (TABLE_PARTS.has(open[open.length - 1])) start('td', NONE);
  };
  const start = (tag, attributes) => {
    const place = PLACE[tag];
    if (place) {
      const [ends, needs] = place;
      const until = (LISTED.has(tag) ? ['table', 'ul', 'ol', 'dl'] : ['table']).filter((t) => !needs.includes(t));
      let parent = inside(needs, until);
      if (parent === -1 && (tag === 'td' || tag === 'th') && inside(['table']) !== -1) {
        start('tr', NONE); // left out, as HTML allows
        parent = inside(needs, until);
      }
      if (parent === -1) return;
      for (let i = parent + 1; i < open.length; i++) {
        if (ends.includes(open[i])) {
          closeTo(i);
          break;
        }
      }
      // still inside something else of its table or list: not a place for it
      if (TABLE_PARTS.has(open[parent]) && open.length > parent + 1) return;
    } else cell();
    if (BLOCKS.has(tag)) {
      const p = inside(['p'], CELLS);
      if (p !== -1) closeTo(p);
    }
    if (HEADINGS.has(tag) && HEADINGS.has(open[open.length - 1])) closeTo(open.length - 1);
    if (tag === 'a') {
      const a = inside(['a']); // a link in a link: the first ends
      if (a !== -1) {
        if (inside(CELLS) > a || inside(['ul', 'ol', 'dl', 'table']) > a) return;
        closeTo(a);
      }
    }
    // a table leaves room for its section, row, and cell
    if (open.length >= (tag === 'table' ? MAX_DEPTH - 4 : MAX_DEPTH)) {
      if (!EMPTY.has(tag)) tooDeep.set(tag, (tooDeep.get(tag) ?? 0) + 1);
      return;
    }
    let s = `<${tag}`;
    for (const [name, value] of attributes) {
      if (!tags.get(tag).has(name)) continue;
      const rule = Object.hasOwn(RULES, name) ? RULES[name] : null;
      if (!rule) s += ` ${name}="${escape(value, TEXT)}"`;
      else {
        const v = value.length > MAX_VALUE ? null : rule(decode(value));
        if (v !== null) s += ` ${name}="${escape(v, VALUE)}"`;
      }
    }
    write(`${s}>`);
    if (!EMPTY.has(tag)) open.push(tag);
  };
  const end = (tag) => {
    const dropped = tooDeep.get(tag);
    if (dropped) {
      tooDeep.set(tag, dropped - 1);
      return;
    }
    // an end tag does not reach out of the cell, list, or table it is in
    const barrier = ['td', 'th', 'caption', 'li', 'dd', 'table'].filter((t) => t !== tag);
    const stop = tag === 'table' || tag === 'tr' || tag === 'td' || tag === 'th' || SECTIONS.includes(tag) ? ['table'].filter((t) => t !== tag) : tag === 'ul' || tag === 'ol' || tag === 'dl' ? ['td', 'th', 'caption', 'table'] : barrier;
    const i = inside([tag], stop);
    if (i !== -1) closeTo(i);
  };
  const content = (s) => {
    if (s === '') return;
    if (TABLE_PARTS.has(open[open.length - 1])) {
      if (!/[^\t\n\f\r ]/.test(s)) return write(s);
      cell();
    }
    write(escape(s, TEXT));
  };

  /** Reads a tag's attributes from i (after its name): { attributes, next (after ">"), closed ("/>") }, or null at the end. */
  const readAttributes = (i) => {
    const attributes = new Map();
    for (;;) {
      const from = i;
      while (i < input.length && (SPACE.test(input[i]) || input[i] === '/')) i++;
      if (i >= input.length) return null;
      if (input[i] === '>') return { attributes, next: i + 1, closed: i > from && input[i - 1] === '/' };
      const nameAt = i;
      i++; // a name may start with "="
      while (i < input.length && !SPACE.test(input[i]) && input[i] !== '/' && input[i] !== '>' && input[i] !== '=') i++;
      const name = input.slice(nameAt, i).toLowerCase();
      while (i < input.length && SPACE.test(input[i])) i++;
      let value = '';
      if (input[i] === '=') {
        i++;
        while (i < input.length && SPACE.test(input[i])) i++;
        const quote = input[i];
        if (quote === '"' || quote === "'") {
          const to = input.indexOf(quote, i + 1);
          if (to === -1) return null;
          value = input.slice(i + 1, to);
          i = to + 1;
        } else {
          const from = i;
          while (i < input.length && !SPACE.test(input[i]) && input[i] !== '>') i++;
          value = input.slice(from, i);
        }
      }
      if (!attributes.has(name)) attributes.set(name, value); // the first of a name counts, as in browsers
    }
  };

  let skipping = null; // inside a dropped element that nests (svg, select): its name, and how many are open
  let skipDepth = 0;
  let i = 0;
  while (i < input.length) {
    const lt = input.indexOf('<', i);
    if (lt === -1) {
      if (!skipping) content(input.slice(i));
      break;
    }
    if (lt > i && !skipping) content(input.slice(i, lt));
    const c = input.charCodeAt(lt + 1);
    if (c === 33 || c === 63 || (c === 47 && !isLetter(input.charCodeAt(lt + 2)))) {
      // a comment, a doctype, <?...>, </...>: nothing is written
      let to;
      if (input.startsWith('<!--', lt)) {
        if (input.startsWith('>', lt + 4)) to = lt + 5;
        else if (input.startsWith('->', lt + 4)) to = lt + 6;
        else {
          const close = /--!?>/g;
          close.lastIndex = lt + 4;
          to = close.exec(input) ? close.lastIndex : -1;
        }
      } else {
        const gt = input.indexOf('>', lt + 1);
        to = gt === -1 ? -1 : gt + 1;
      }
      if (to === -1) break;
      i = to;
      continue;
    }
    const isEnd = c === 47;
    if (!isEnd && !isLetter(c)) {
      if (!skipping) content('<');
      i = lt + 1;
      continue;
    }
    let to = lt + (isEnd ? 2 : 1);
    const nameAt = to;
    while (to < input.length && !SPACE.test(input[to]) && input[to] !== '/' && input[to] !== '>') to++;
    const tag = input.slice(nameAt, to).toLowerCase();
    const read = readAttributes(to);
    if (!read) break; // the input ends inside a tag
    i = read.next;
    if (skipping) {
      if (tag === skipping && !(read.closed && FOREIGN.has(tag))) skipDepth += isEnd ? -1 : 1;
      if (skipDepth === 0) skipping = null;
      continue;
    }
    if (isEnd) {
      if (tags.has(tag)) end(tag);
    } else if (DROPPED.has(tag)) {
      if (RAW.has(tag)) {
        const close = new RegExp(`</${tag}(?=[\\t\\n\\f\\r />])`, 'gi');
        close.lastIndex = i;
        const found = tag === 'plaintext' ? null : close.exec(input);
        if (!found) break;
        const after = readAttributes(close.lastIndex);
        if (!after) break;
        i = after.next;
      } else if (!(read.closed && FOREIGN.has(tag))) {
        skipping = tag;
        skipDepth = 1;
      }
    } else if (tags.has(tag)) start(tag, read.attributes);
  }
  closeTo(0);
  return out.join('');
}
