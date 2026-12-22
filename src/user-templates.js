// Templates that users write, in a subset of Liquid that cannot run code: what createTemplates().renderString renders.
//
// A template is parsed into a tree and interpreted; nothing is ever compiled. It reads only the data it is given, and of
// that only own properties of plain objects and the elements of arrays (plus size, first, last): no prototype, no
// method, no function is reachable from a template, because nothing but the data's own values is ever read and no
// value is ever called. Every output is HTML-escaped and there is no filter that turns escaping off. Each render is
// bounded: the template's size and nesting, the steps it takes (loop iterations, outputs, filters), and the length of
// every string it builds (checked before the string is made, so a filter cannot allocate past the limit).
//
// The language: {{ value | filter: arg }}, {% if %} {% elsif %} {% else %} {% endif %}, {% unless %}, {% case %}
// {% when %}, {% for x in list limit: n offset: n reversed %} with forloop and {% else %}, ranges (1..n), {% assign %},
// {% capture %}, {% comment %}, {% raw %}, and whitespace control ({%- -%}). No include, render, or layout: a template
// reads no file. It has no Node API and no state between renders, so it can run anywhere (the template worker runs it,
// src/template-worker.js; it can be bundled into a wasm handler too).

const DEFAULT_LIMITS = { templateBytes: 64 * 1024, depth: 32, steps: 100_000, outputBytes: 1024 * 1024 };

export class TemplateError extends Error {
  constructor(message, line) {
    super(line ? `line ${line}: ${message}` : message);
    // defined, not assigned: in the template worker Error.prototype is frozen, and assigning name would throw
    Object.defineProperty(this, 'name', { value: 'TemplateError', writable: true, configurable: true });
    Object.defineProperty(this, 'code', { value: 'ERR_LOOTLESS_TEMPLATE', writable: true, configurable: true, enumerable: true });
  }
}

const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
const isPlain = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

// ── Lexer: text, {{ output }}, and {% tag %} ──

function lex(source) {
  const parts = [];
  let i = 0;
  let line = 1;
  const lineAt = (from, to) => {
    for (let k = from; k < to; k++) if (source.charCodeAt(k) === 10) line++;
  };
  let trimNext = false;
  while (i < source.length) {
    const open = source.indexOf('{', i);
    let start = -1;
    for (let k = open; k !== -1 && k < source.length; k = source.indexOf('{', k + 1)) {
      const c = source[k + 1];
      if (c === '{' || c === '%') {
        start = k;
        break;
      }
    }
    let text = source.slice(i, start === -1 ? source.length : start);
    const textLine = line;
    lineAt(i, start === -1 ? source.length : start);
    if (start === -1) {
      if (trimNext) text = text.trimStart();
      if (text) parts.push({ t: 'text', v: text, line: textLine });
      break;
    }
    const isTag = source[start + 1] === '%';
    const close = isTag ? '%}' : '}}';
    const end = source.indexOf(close, start + 2);
    if (end === -1) throw new TemplateError(`${isTag ? '{%' : '{{'} is not closed with ${close}`, line);
    let inner = source.slice(start + 2, end);
    const trimLeft = inner.startsWith('-');
    const trimRight = inner.endsWith('-');
    if (trimLeft) inner = inner.slice(1);
    if (trimRight) inner = inner.slice(0, -1);
    if (trimNext) text = text.trimStart();
    if (trimLeft) text = text.trimEnd();
    if (text) parts.push({ t: 'text', v: text, line: textLine });
    const markupLine = line;
    lineAt(start, end + 2);
    i = end + 2;
    trimNext = trimRight;
    if (!isTag) {
      parts.push({ t: 'out', v: inner.trim(), line: markupLine });
      continue;
    }
    const body = inner.trim();
    const name = /^[a-z]+/.exec(body)?.[0] ?? '';
    // raw and comment: everything up to the closing tag is text (raw) or nothing (comment)
    if (name === 'raw' || name === 'comment') {
      const endTag = new RegExp(`\\{%-?\\s*end${name}\\s*-?%\\}`, 'g');
      endTag.lastIndex = i;
      const m = endTag.exec(source);
      if (!m) throw new TemplateError(`{% ${name} %} is not closed with {% end${name} %}`, markupLine);
      if (name === 'raw' && m.index > i) parts.push({ t: 'text', v: source.slice(i, m.index), line });
      lineAt(i, m.index + m[0].length);
      trimNext = m[0].endsWith('-%}');
      i = m.index + m[0].length;
      continue;
    }
    parts.push({ t: 'tag', name, args: body.slice(name.length).trim(), line: markupLine });
  }
  return parts;
}

// ── Expressions: literals, variables, ranges, filters, conditions ──

const TOKEN = /\s*(?:(-?\d+(?:\.\d+)?)|('[^']*'|"[^"]*")|([A-Za-z_][\w-]*\??)|(\.\.|==|!=|<>|<=|>=|[<>=.[\]|:,()]))/y;

function tokens(text, line) {
  const out = [];
  const end = text.trimEnd().length;
  let at = 0;
  while (at < end) {
    TOKEN.lastIndex = at;
    const m = TOKEN.exec(text);
    if (!m) throw new TemplateError(`cannot read ${JSON.stringify(text.slice(at).trim().slice(0, 20))}`, line);
    at = TOKEN.lastIndex;
    if (m[1] !== undefined) out.push({ k: 'num', v: Number(m[1]) });
    else if (m[2] !== undefined) out.push({ k: 'str', v: m[2].slice(1, -1) });
    else if (m[3] !== undefined) out.push({ k: 'id', v: m[3] });
    else out.push({ k: 'p', v: m[4] });
  }
  return out;
}

class Reader {
  constructor(text, line) {
    this.t = tokens(text, line);
    this.i = 0;
    this.line = line;
  }
  peek(v) {
    const t = this.t[this.i];
    return t && (v === undefined || t.v === v) ? t : null;
  }
  take(v) {
    const t = this.peek(v);
    if (t) this.i++;
    return t;
  }
  need(v, what) {
    const t = this.take(v);
    if (!t) throw new TemplateError(`expected ${what ?? JSON.stringify(v)}${this.peek() ? `, found ${JSON.stringify(String(this.peek().v))}` : ''}`, this.line);
    return t;
  }
  done() {
    if (this.i < this.t.length) throw new TemplateError(`unexpected ${JSON.stringify(String(this.t[this.i].v))}`, this.line);
  }
}

const KEYWORDS = { true: true, false: false, nil: null, null: null };
// expressions nest (a[b[c]], ranges in ranges) and conditions chain (a or b or c): both bounded, so that neither the
// parser nor the renderer recurses deeper than this
const MAX_EXPRESSION = 32;

function readValue(r, depth = 0) {
  if (depth > MAX_EXPRESSION) throw new TemplateError(`an expression nested deeper than ${MAX_EXPRESSION}`, r.line);
  const t = r.take();
  if (!t) throw new TemplateError('expected a value', r.line);
  if (t.k === 'num' || t.k === 'str') return { lit: t.v };
  if (t.k === 'p' && t.v === '(') {
    const from = readValue(r, depth + 1);
    r.need('..', '".." in a range (1..5)');
    const to = readValue(r, depth + 1);
    r.need(')');
    return { range: [from, to] };
  }
  if (t.k !== 'id') throw new TemplateError(`unexpected ${JSON.stringify(String(t.v))}`, r.line);
  if (own(KEYWORDS, t.v)) return { lit: KEYWORDS[t.v] };
  if (t.v === 'empty' || t.v === 'blank') return { empty: true };
  const path = [{ lit: t.v }];
  for (;;) {
    if (r.take('.')) path.push({ lit: r.need(undefined, 'a name after "."').v });
    else if (r.take('[')) {
      path.push(readValue(r, depth + 1));
      r.need(']');
    } else break;
  }
  return { path };
}

function readFilters(r) {
  const filters = [];
  while (r.take('|')) {
    const name = r.need(undefined, 'a filter name').v;
    if (!own(FILTERS, name)) throw new TemplateError(`unknown filter "${name}" (known: ${Object.keys(FILTERS).join(', ')})`, r.line);
    const args = [];
    if (r.take(':')) {
      do args.push(readValue(r));
      while (r.take(','));
    }
    const [min, max] = FILTERS[name].arity;
    if (args.length < min || args.length > max) throw new TemplateError(`filter "${name}" takes ${min === max ? min : `${min} to ${max}`} argument${max === 1 ? '' : 's'}`, r.line);
    filters.push({ name, args });
  }
  return filters;
}

const COMPARE = new Set(['==', '!=', '<>', '<', '>', '<=', '>=', 'contains']);

// a or b and c: right to left, without precedence, as Liquid does; at most MAX_EXPRESSION terms
function readCondition(r) {
  const terms = [];
  const ops = [];
  for (;;) {
    const left = readValue(r);
    let node = { value: left };
    if (COMPARE.has(r.peek()?.v)) node = { op: r.take().v, left, right: readValue(r) };
    terms.push(node);
    const op = r.peek()?.v;
    if (op !== 'and' && op !== 'or') break;
    if (terms.length >= MAX_EXPRESSION) throw new TemplateError(`a condition of more than ${MAX_EXPRESSION} terms`, r.line);
    ops.push(r.take().v);
  }
  let node = terms.pop();
  while (terms.length) node = { logic: ops.pop(), left: terms.pop(), right: node };
  return node;
}

// ── Parser: a tree of nodes ──

const BLOCKS = { if: ['elsif', 'else', 'endif'], unless: ['elsif', 'else', 'endunless'], case: ['when', 'else', 'endcase'], for: ['else', 'endfor'], capture: ['endcapture'] };
const TAGS = ['if', 'elsif', 'else', 'endif', 'unless', 'endunless', 'case', 'when', 'endcase', 'for', 'endfor', 'assign', 'capture', 'endcapture', 'comment', 'raw'];

export function parseTemplate(source, limits = {}) {
  const lim = { ...DEFAULT_LIMITS, ...limits };
  if (typeof source !== 'string') throw new TemplateError('a template must be a string');
  if (source.length > lim.templateBytes) throw new TemplateError(`the template is longer than ${lim.templateBytes} characters (limits.templateBytes)`);
  const parts = lex(source);
  let at = 0;
  // body until one of `ends` (a tag name); returns [nodes, the tag that ended it]
  const body = (ends, depth, opener) => {
    if (depth > lim.depth) throw new TemplateError(`blocks nested deeper than ${lim.depth} (limits.depth)`, parts[at - 1]?.line);
    const nodes = [];
    while (at < parts.length) {
      const p = parts[at++];
      if (p.t === 'text') nodes.push({ text: p.v });
      else if (p.t === 'out') {
        const r = new Reader(p.v, p.line);
        const value = readValue(r);
        const filters = readFilters(r);
        r.done();
        nodes.push({ out: value, filters, line: p.line });
      } else if (ends.includes(p.name)) return [nodes, p];
      else if (p.name.startsWith('end') || p.name === 'else' || p.name === 'elsif' || p.name === 'when') throw new TemplateError(`unexpected {% ${p.name} %}`, p.line);
      else nodes.push(tag(p, depth));
    }
    if (opener) throw new TemplateError(`{% ${opener.name} %} is not closed with {% ${ends[ends.length - 1]} %}`, opener.line);
    return [nodes, null];
  };
  const tag = (p, depth) => {
    const r = new Reader(p.args, p.line);
    switch (p.name) {
      case 'if':
      case 'unless': {
        const branches = [];
        let cond = readCondition(r);
        r.done();
        if (p.name === 'unless') cond = { not: cond };
        for (;;) {
          const [nodes, end] = body(BLOCKS[p.name], depth + 1, p);
          branches.push({ cond, nodes });
          if (end.name === 'elsif') {
            const er = new Reader(end.args, end.line);
            cond = readCondition(er);
            er.done();
          } else if (end.name === 'else') {
            const [rest] = body([`end${p.name}`], depth + 1, p);
            branches.push({ cond: null, nodes: rest });
            break;
          } else break;
        }
        return { branches, line: p.line };
      }
      case 'case': {
        const subject = readValue(r);
        r.done();
        const [, first] = body(BLOCKS.case, depth + 1, p); // text before the first when is ignored, as in Liquid
        const branches = [];
        let end = first;
        while (end.name !== 'endcase') {
          let values = null;
          if (end.name === 'when') {
            const wr = new Reader(end.args, end.line);
            values = [];
            do values.push(readValue(wr));
            while (wr.take(',') || wr.take('or'));
            wr.done();
          }
          const [nodes, next] = body(end.name === 'else' ? ['endcase'] : BLOCKS.case, depth + 1, p);
          branches.push({ cond: values ? { anyOf: values, subject } : null, nodes });
          end = next;
        }
        return { branches, line: p.line };
      }
      case 'for': {
        const name = r.need(undefined, 'a variable name').v;
        if (r.need(undefined, '"in"').v !== 'in') throw new TemplateError('expected "in"', p.line);
        const list = readValue(r);
        const opts = {};
        while (r.peek()) {
          const o = r.take().v;
          if (o === 'reversed') opts.reversed = true;
          else if (o === 'limit' || o === 'offset') {
            r.need(':');
            opts[o] = readValue(r);
          } else throw new TemplateError(`unknown for option "${o}" (known: limit, offset, reversed)`, p.line);
        }
        const [nodes, end] = body(BLOCKS.for, depth + 1, p);
        const [empty] = end.name === 'else' ? body(['endfor'], depth + 1, p) : [null];
        return { for: name, list, opts, nodes, empty, line: p.line };
      }
      case 'assign': {
        const name = r.need(undefined, 'a variable name').v;
        r.need('=', '"=" in {% assign name = value %}');
        const value = readValue(r);
        const filters = readFilters(r);
        r.done();
        return { assign: name, value, filters, line: p.line };
      }
      case 'capture': {
        const name = r.need(undefined, 'a variable name').v;
        r.done();
        const [nodes] = body(BLOCKS.capture, depth + 1, p);
        return { capture: name, nodes, line: p.line };
      }
      default:
        throw new TemplateError(`unknown tag "${p.name}" (known: ${TAGS.filter((t) => !t.startsWith('end') && !['elsif', 'else', 'when'].includes(t)).join(', ')}; a template reads no file, so there is no include or render)`, p.line);
    }
  };
  const [nodes, stray] = body([], 0, null);
  if (stray) throw new TemplateError(`unexpected {% ${stray.name} %}`, stray.line);
  return { nodes };
}

// ── Rendering ──

const ESC = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
const escapeHtml = (s) => s.replace(/[&<>"']/g, (c) => ESC[c]);

function toText(v) {
  if (v === null || v === undefined) return '';
  if (typeof v === 'string') return v;
  if (typeof v === 'number') return Number.isFinite(v) ? String(v) : '';
  if (typeof v === 'boolean') return v ? 'true' : 'false';
  if (Array.isArray(v)) return v.map(toText).join('');
  return '';
}

/** Render a parsed template with JSON data (as JSON.parse makes it). Throws TemplateError. */
export function renderTemplate(template, data, limits = {}) {
  const lim = { ...DEFAULT_LIMITS, ...limits };
  let steps = 0;
  const step = (line) => {
    if (++steps > lim.steps) throw new TemplateError(`the template took more than ${lim.steps} steps (limits.steps)`, line);
  };
  // every string a template builds is checked against the output limit, before it is built where it could be large
  const fits = (n, line) => {
    if (n > lim.outputBytes) throw new TemplateError(`a value longer than ${lim.outputBytes} characters (limits.outputBytes)`, line);
  };
  // work in proportion to its size: a step per element of a list, and per KB of a string a filter or output goes
  // through, so that CPU is bounded by limits.steps whatever one step handles
  const charge = (n, line) => {
    steps += n;
    if (steps > lim.steps) throw new TemplateError(`the template took more than ${lim.steps} steps (limits.steps)`, line);
  };
  const work = (chars, line) => charge(Math.floor(chars / 1024), line);
  // what assign and capture hold, together: each value fits outputBytes, and all of them 4 × outputBytes
  const heldBy = Object.create(null);
  let held = 0;
  const sizeOf = (v, line) => {
    if (typeof v === 'string') return v.length;
    if (!Array.isArray(v)) return 8;
    charge(v.length, line);
    let n = 0;
    for (let i = 0; i < v.length; i++) n += typeof v[i] === 'string' ? v[i].length + 8 : 8;
    return n;
  };
  const hold = (name, v, line) => {
    const size = sizeOf(v, line);
    held += size - (heldBy[name] ?? 0);
    heldBy[name] = size;
    if (held > lim.outputBytes * 4) throw new TemplateError(`assign and capture hold more than ${lim.outputBytes * 4} characters (4 × limits.outputBytes)`, line);
    assigned[name] = v;
  };
  // the data, then what assign and capture set (for the rest of the template; the data is not changed), then loops
  const assigned = Object.create(null);
  const scopes = [isPlain(data) ? data : {}, assigned];
  const lookupName = (name) => {
    for (let i = scopes.length - 1; i >= 0; i--) if (own(scopes[i], name)) return scopes[i][name];
    return undefined;
  };
  const member = (v, key) => {
    if (Array.isArray(v)) {
      if (typeof key === 'number' && Number.isInteger(key)) {
        const k = key < 0 ? v.length + key : key;
        return k >= 0 && k < v.length && own(v, k) ? v[k] : undefined;
      }
      if (key === 'size') return v.length;
      if (key === 'first') return v.length && own(v, 0) ? v[0] : undefined;
      if (key === 'last') return v.length && own(v, v.length - 1) ? v[v.length - 1] : undefined;
      return undefined;
    }
    if (typeof v === 'string') return key === 'size' ? v.length : undefined;
    if (isPlain(v)) {
      if (typeof key === 'number') key = String(key);
      if (typeof key === 'string' && own(v, key)) return v[key];
      return key === 'size' ? Object.keys(v).length : undefined;
    }
    return undefined;
  };
  const value = (node, line) => {
    if ('lit' in node) return node.lit;
    if (node.empty) return EMPTY;
    if (node.range) {
      const from = Math.trunc(Number(value(node.range[0], line)));
      const to = Math.trunc(Number(value(node.range[1], line)));
      if (!Number.isSafeInteger(from) || !Number.isSafeInteger(to)) throw new TemplateError('a range needs two whole numbers (at most 2^53 - 1)', line);
      return { range: [from, to] };
    }
    charge(node.path.length, line);
    let v = lookupName(node.path[0].lit);
    for (let i = 1; i < node.path.length; i++) {
      const k = node.path[i];
      v = member(v, 'lit' in k ? k.lit : value(k, line));
    }
    return v;
  };
  const isEmpty = (v) => v === '' || (Array.isArray(v) && !v.length) || (isPlain(v) && !Object.keys(v).length);
  const truthy = (v) => v !== false && v !== null && v !== undefined;
  const condition = (c, line) => {
    step(line);
    if (c.not) return !condition(c.not, line);
    if (c.logic) return c.logic === 'and' ? condition(c.left, line) && condition(c.right, line) : condition(c.left, line) || condition(c.right, line);
    if (c.anyOf) {
      charge(c.anyOf.length, line);
      const s = value(c.subject, line);
      return c.anyOf.some((n) => equal(s, value(n, line)));
    }
    if (!c.op) return truthy(value(c.value, line));
    const a = value(c.left, line);
    const b = value(c.right, line);
    switch (c.op) {
      case '==':
        return equal(a, b);
      case '!=':
      case '<>':
        return !equal(a, b);
      case 'contains':
        if (typeof a === 'string' && typeof b === 'string') {
          work(a.length, line);
          return a.includes(b);
        }
        if (!Array.isArray(a)) return false;
        charge(a.length, line);
        for (let i = 0; i < a.length; i++) if (own(a, i) && equal(a[i], b)) return true;
        return false;
      default: {
        if (!((typeof a === 'number' && typeof b === 'number') || (typeof a === 'string' && typeof b === 'string'))) return false;
        return c.op === '<' ? a < b : c.op === '>' ? a > b : c.op === '<=' ? a <= b : a >= b;
      }
    }
  };
  const equal = (a, b) => {
    if (a === EMPTY && b === EMPTY) return true;
    if (a === EMPTY) return isEmpty(b);
    if (b === EMPTY) return isEmpty(a);
    if (a === undefined) a = null;
    if (b === undefined) b = null;
    return a === b;
  };
  // a filter over a list costs a step per element, charged before it runs (split: before the list is made); a string
  // result is checked against outputBytes after (filters that can grow one past it check before)
  const filtered = (v, filters, line) => {
    for (const f of filters) {
      step(line);
      if (Array.isArray(v)) charge(v.length, line);
      else if (typeof v === 'string') work(v.length, line);
      v = FILTERS[f.name].fn(v === EMPTY ? '' : v, f.args.map((a) => value(a, line)), { fits: (n) => fits(n, line), charge: (n) => charge(n, line), line });
      if (typeof v === 'string') {
        fits(v.length, line);
        work(v.length, line);
      }
    }
    return v;
  };
  // what a for loop goes through, by index: nothing is copied, so offset and limit cost nothing however long the list
  const view = (v, line) => {
    if (Array.isArray(v)) return { length: v.length, at: (i) => (own(v, i) ? v[i] : null) };
    if (v && v.range) {
      const [from, to] = v.range;
      return { length: Math.max(0, to - from + 1), at: (i) => from + i };
    }
    if (isPlain(v)) {
      const keys = Object.keys(v);
      charge(keys.length, line);
      return { length: keys.length, at: (i) => [keys[i], v[keys[i]]] };
    }
    return { length: 0, at: () => null };
  };
  // a value as text, a step per element of a list (iterative: data may nest deeper than the stack allows)
  const textOf = (v, line) => {
    if (!Array.isArray(v)) return toText(v);
    let s = '';
    const stack = [[v, 0]];
    while (stack.length) {
      const top = stack[stack.length - 1];
      if (top[1] >= top[0].length) {
        stack.pop();
        continue;
      }
      const x = own(top[0], top[1]) ? top[0][top[1]] : null;
      top[1]++;
      step(line);
      if (Array.isArray(x)) stack.push([x, 0]);
      else {
        const t = toText(x);
        fits(s.length + t.length, line);
        s += t;
      }
    }
    return s;
  };
  let out = '';
  const emit = (s, line) => {
    fits(out.length + s.length, line);
    work(s.length, line);
    out += s;
  };
  // escaped output: its length is counted before the escaped string is made
  const emitEscaped = (s, line) => {
    let n = s.length;
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i);
      if (c === 38) n += 4;
      else if (c === 60 || c === 62) n += 3;
      else if (c === 34 || c === 39) n += 5;
    }
    fits(out.length + n, line);
    emit(escapeHtml(s), line);
  };
  const run = (nodes) => {
    for (const n of nodes) {
      if ('text' in n) {
        step();
        emit(n.text);
      } else if ('out' in n) {
        step(n.line);
        const v = filtered(value(n.out, n.line), n.filters, n.line);
        emitEscaped(textOf(v === EMPTY ? '' : v, n.line), n.line);
      } else if (n.branches) {
        const b = n.branches.find((x) => x.cond === null || condition(x.cond, n.line));
        if (b) run(b.nodes);
      } else if ('for' in n) {
        const list = view(value(n.list, n.line), n.line);
        const whole = (x) => Math.max(0, Math.trunc(Number(x)) || 0);
        const start = Math.min(list.length, n.opts.offset ? whole(value(n.opts.offset, n.line)) : 0);
        const count = Math.min(list.length - start, n.opts.limit ? whole(value(n.opts.limit, n.line)) : list.length);
        if (!count) {
          if (n.empty) run(n.empty);
          continue;
        }
        const scope = Object.create(null);
        scopes.push(scope);
        try {
          for (let i = 0; i < count; i++) {
            step(n.line);
            scope[n.for] = list.at(n.opts.reversed ? start + count - 1 - i : start + i);
            scope.forloop = { index: i + 1, index0: i, rindex: count - i, rindex0: count - i - 1, first: i === 0, last: i === count - 1, length: count };
            run(n.nodes);
          }
        } finally {
          scopes.pop();
        }
      } else if ('assign' in n) {
        step(n.line);
        const v = filtered(value(n.value, n.line), n.filters, n.line);
        hold(n.assign, v === EMPTY ? '' : v, n.line);
      } else if ('capture' in n) {
        step(n.line);
        const saved = out;
        out = '';
        try {
          run(n.nodes);
          hold(n.capture, out, n.line);
        } finally {
          out = saved;
        }
      }
    }
  };
  run(template.nodes);
  return out;
}

const EMPTY = Object.freeze({ empty: true });

// ── Filters: none calls a value, reads beyond own data, or builds a string before checking its length ──

const str = (v) => toText(v);
const num = (v) => {
  const n = typeof v === 'number' ? v : Number(v);
  return Number.isFinite(n) ? n : 0;
};
// a list as its own elements only: a hole reads as nil, never as an index inherited from Array.prototype
const ownElements = (v) => Array.from({ length: v.length }, (_, i) => (own(v, i) ? v[i] : null));
const arr = (v) => (Array.isArray(v) ? ownElements(v) : v === null || v === undefined ? [] : [v]);
const integer = (v) => Math.trunc(num(v));
const SPACE = /\s/;

/** How many times needle (not empty) occurs in s. */
function occurrences(s, needle) {
  let n = 0;
  for (let i = s.indexOf(needle); i !== -1; i = s.indexOf(needle, i + needle.length)) n++;
  return n;
}

function replaceChecked(s, find, by, first, fits, charge) {
  if (find === '') {
    // Liquid inserts at the start only for replace_first; for replace, between every character
    const n = first ? 1 : s.length + 1;
    fits(s.length + n * by.length);
    if (!first) charge(n); // a step per character, as split does
    return first ? by + s : by + [...s].join(by) + (s.length ? by : '');
  }
  const n = first ? (s.includes(find) ? 1 : 0) : occurrences(s, find);
  fits(s.length + n * (by.length - find.length));
  if (!first) charge(Math.floor(n / 8));
  if (first) {
    const i = s.indexOf(find);
    return i === -1 ? s : s.slice(0, i) + by + s.slice(i + find.length);
  }
  return s.split(find).join(by);
}

const MONTHS = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];
const DAYS = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
const pad = (n, w = 2) => String(n).padStart(w, '0');

function formatDate(v, format) {
  const d = v === 'now' || v === 'today' ? new Date() : typeof v === 'number' ? new Date(v * 1000) : typeof v === 'string' ? new Date(v) : null;
  if (!d || Number.isNaN(d.getTime())) return v;
  // UTC, no width or padding flags: each directive makes at most a few characters
  return String(format).replace(/%([a-zA-Z%])/g, (m, c) => {
    switch (c) {
      case 'Y': return String(d.getUTCFullYear());
      case 'y': return pad(d.getUTCFullYear() % 100);
      case 'm': return pad(d.getUTCMonth() + 1);
      case 'd': return pad(d.getUTCDate());
      case 'e': return String(d.getUTCDate());
      case 'H': return pad(d.getUTCHours());
      case 'I': return pad(d.getUTCHours() % 12 || 12);
      case 'M': return pad(d.getUTCMinutes());
      case 'S': return pad(d.getUTCSeconds());
      case 'p': return d.getUTCHours() < 12 ? 'AM' : 'PM';
      case 'B': return MONTHS[d.getUTCMonth()];
      case 'b': return MONTHS[d.getUTCMonth()].slice(0, 3);
      case 'A': return DAYS[d.getUTCDay()];
      case 'a': return DAYS[d.getUTCDay()].slice(0, 3);
      case 'j': return pad(Math.floor((d - Date.UTC(d.getUTCFullYear(), 0, 1)) / 864e5) + 1, 3);
      case 'Z': return 'UTC';
      case '%': return '%';
      default: return m;
    }
  });
}

const sortKey = (v) => (typeof v === 'number' ? [0, v] : typeof v === 'string' ? [1, v] : [2, 0]);

const FILTERS = Object.freeze({
  // text
  upcase: { arity: [0, 0], fn: (v) => str(v).toUpperCase() },
  downcase: { arity: [0, 0], fn: (v) => str(v).toLowerCase() },
  capitalize: { arity: [0, 0], fn: (v) => ((s) => s.charAt(0).toUpperCase() + s.slice(1).toLowerCase())(str(v)) },
  strip: { arity: [0, 0], fn: (v) => str(v).trim() },
  lstrip: { arity: [0, 0], fn: (v) => str(v).trimStart() },
  rstrip: { arity: [0, 0], fn: (v) => str(v).trimEnd() },
  strip_newlines: { arity: [0, 0], fn: (v) => str(v).replace(/\r?\n/g, '') },
  append: { arity: [1, 1], fn: (v, [a], { fits }) => (fits(str(v).length + str(a).length), str(v) + str(a)) },
  prepend: { arity: [1, 1], fn: (v, [a], { fits }) => (fits(str(v).length + str(a).length), str(a) + str(v)) },
  replace: { arity: [2, 2], fn: (v, [a, b], { fits, charge }) => replaceChecked(str(v), str(a), str(b), false, fits, charge) },
  replace_first: { arity: [2, 2], fn: (v, [a, b], { fits }) => replaceChecked(str(v), str(a), str(b), true, fits) },
  remove: { arity: [1, 1], fn: (v, [a], { fits, charge }) => replaceChecked(str(v), str(a), '', false, fits, charge) },
  remove_first: { arity: [1, 1], fn: (v, [a], { fits }) => replaceChecked(str(v), str(a), '', true, fits) },
  truncate: {
    arity: [0, 2],
    fn: (v, [n = 50, end = '...'], { fits }) => {
      const s = str(v);
      const e = str(end);
      fits(Math.min(s.length, Math.max(0, integer(n))) + e.length);
      const len = Math.max(0, integer(n));
      return s.length <= len ? s : s.slice(0, Math.max(0, len - e.length)) + e;
    },
  },
  truncatewords: {
    arity: [0, 2],
    // the words up to the one past n, each a step: a long text is scanned only as far as it is used
    fn: (v, [n = 15, end = '...'], { fits, charge }) => {
      const s = str(v);
      const len = Math.max(1, integer(n));
      fits(s.length + str(end).length);
      const words = [];
      let i = 0;
      while (i < s.length && words.length <= len) {
        while (i < s.length && SPACE.test(s[i])) i++;
        const from = i;
        while (i < s.length && !SPACE.test(s[i])) i++;
        if (i > from) {
          charge(1);
          words.push(s.slice(from, i));
        }
      }
      return words.length <= len ? words.join(' ') : words.slice(0, len).join(' ') + str(end);
    },
  },
  split: {
    arity: [1, 1],
    fn: (v, [sep], { charge }) => {
      const s = str(v);
      const by = str(sep);
      charge(by === '' ? s.length : occurrences(s, by) + 1);
      return s.split(by);
    },
  },
  url_encode: { arity: [0, 0], fn: (v, _, { fits }) => (fits(str(v).length * 9), encodeURIComponent(str(v).toWellFormed()).replace(/%20/g, '+')) },
  // output is always escaped: escape is accepted, and does nothing more, so a template written for Liquid is not escaped twice
  escape: { arity: [0, 0], fn: (v) => v },
  default: { arity: [1, 1], fn: (v, [d]) => (v === null || v === undefined || v === false || v === '' || (Array.isArray(v) && !v.length) ? d : v) },
  size: { arity: [0, 0], fn: (v) => (Array.isArray(v) || typeof v === 'string' ? v.length : isPlain(v) ? Object.keys(v).length : 0) },
  // a format of at most 200 characters: each directive grows to at most 9, so a date is never large
  date: {
    arity: [1, 1],
    fn: (v, [f], { line }) => {
      if (str(f).length > 200) throw new TemplateError('date: a format of more than 200 characters', line);
      return formatDate(v, str(f));
    },
  },
  // numbers
  plus: { arity: [1, 1], fn: (v, [a]) => num(v) + num(a) },
  minus: { arity: [1, 1], fn: (v, [a]) => num(v) - num(a) },
  times: { arity: [1, 1], fn: (v, [a]) => num(v) * num(a) },
  divided_by: {
    arity: [1, 1],
    fn: (v, [a], { line }) => {
      const d = num(a);
      if (d === 0) throw new TemplateError('divided_by: division by zero', line);
      return Number.isInteger(num(v)) && Number.isInteger(d) ? Math.floor(num(v) / d) : num(v) / d;
    },
  },
  modulo: {
    arity: [1, 1],
    fn: (v, [a], { line }) => {
      const d = num(a);
      if (d === 0) throw new TemplateError('modulo: division by zero', line);
      return num(v) % d;
    },
  },
  round: { arity: [0, 1], fn: (v, [n = 0]) => ((p) => Math.round(num(v) * 10 ** p) / 10 ** p)(Math.min(10, Math.max(0, integer(n)))) },
  ceil: { arity: [0, 0], fn: (v) => Math.ceil(num(v)) },
  floor: { arity: [0, 0], fn: (v) => Math.floor(num(v)) },
  abs: { arity: [0, 0], fn: (v) => Math.abs(num(v)) },
  at_least: { arity: [1, 1], fn: (v, [a]) => Math.max(num(v), num(a)) },
  at_most: { arity: [1, 1], fn: (v, [a]) => Math.min(num(v), num(a)) },
  // lists
  first: { arity: [0, 0], fn: (v) => (Array.isArray(v) ? (v.length && own(v, 0) ? v[0] : null) : typeof v === 'string' ? v.charAt(0) : null) },
  last: { arity: [0, 0], fn: (v) => (Array.isArray(v) ? (v.length && own(v, v.length - 1) ? v[v.length - 1] : null) : typeof v === 'string' ? v.charAt(v.length - 1) : null) },
  join: {
    arity: [0, 1],
    fn: (v, [sep = ' '], { fits }) => {
      const list = arr(v).map(str);
      const s = str(sep);
      fits(list.reduce((n, x) => n + x.length, 0) + Math.max(0, list.length - 1) * s.length);
      return list.join(s);
    },
  },
  reverse: { arity: [0, 0], fn: (v) => arr(v).slice().reverse() },
  sort: {
    arity: [0, 1],
    fn: (v, [key]) => {
      const get = key === undefined ? (x) => x : (x) => (isPlain(x) && own(x, str(key)) ? x[str(key)] : null);
      return arr(v)
        .slice()
        .sort((a, b) => {
          const [ta, va] = sortKey(get(a));
          const [tb, vb] = sortKey(get(b));
          return ta - tb || (va < vb ? -1 : va > vb ? 1 : 0);
        });
    },
  },
  uniq: { arity: [0, 0], fn: (v) => Array.from(new Set(arr(v))) },
  compact: { arity: [0, 0], fn: (v) => arr(v).filter((x) => x !== null && x !== undefined) },
  map: { arity: [1, 1], fn: (v, [key]) => arr(v).map((x) => (isPlain(x) && own(x, str(key)) ? x[str(key)] : null)) },
  where: {
    arity: [1, 2],
    fn: (v, args) => {
      const k = str(args[0]);
      return arr(v).filter((x) => isPlain(x) && own(x, k) && (args.length === 1 ? x[k] !== null && x[k] !== false && x[k] !== undefined : x[k] === args[1]));
    },
  },
});

export const FILTER_NAMES = Object.freeze(Object.keys(FILTERS));
