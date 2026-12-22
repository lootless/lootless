// lootless-check: find the code sinks that turn input into code, commands, queries, or markup, before the app runs.
//
// Runtime protections (lockdown, lootless-start) refuse these steps when they happen; this finds them in the source,
// where the fix belongs. It is a lexical check, not a type-aware analysis: it reads tokens (comments and string contents
// are skipped; code inside ${} is code) and follows the names a file imports from vm, child_process, and lodash. A
// finding is something to review, not proof of a bug; a reviewed line is marked with
// `// lootless-ignore <rule>: <reason>` on it or on the line above (without a reason it does nothing). Linear in the
// size of the file.
//
// Where a "/" could start a regular expression or divide, what is read as code depends on which it is. The tokens
// before it decide most cases; where they do not, both readings are searched. Text between JSX tags is read as code: a
// quote or comment sign in it can take what follows it on the page with it.

const RULES = {
  eval: 'eval runs a string as code: parse the data instead (JSON.parse, a schema)',
  'function-constructor': 'Function() builds code from a string: precompile at startup, or avoid it',
  'module-compile': 'Module.prototype._compile turns a string into a module: load files, never strings',
  vm: 'vm compiles and runs code from strings, and is not a security boundary: use an isolation tier',
  'shell-injection': 'a shell command built from a value: use execFile/spawn with an argument array, without a shell',
  'shell-option': 'shell: true runs the command through a shell: pass an argument array without it',
  'sql-concat': 'a query built with a template or +: use the sql`` tag so values are bound parameters',
  'unsafe-raw': 'unsafeRaw() of a value that is not a literal: build markup with html`` (it escapes values)',
  'dynamic-load': 'import() or require() of a value that is not a literal: map allowed names to modules',
  'lodash-template': 'lodash template() compiles a string into code with its own Function reference (lockdown cannot refuse it): precompile templates from files at startup, never from input',
  unreadable: 'what is code from here on depends on how a "/" is read, in too many ways to follow: put regular expressions in new RegExp() or parentheses around the division',
};

const KEYWORDS_BEFORE_REGEX = new Set(['return', 'typeof', 'instanceof', 'in', 'new', 'delete', 'void', 'throw', 'case', 'do', 'else', 'default', 'extends', 'debugger', 'break', 'continue']);
const NAMES_OR_KEYWORDS = new Set(['of', 'yield', 'await']);
const THREE = new Set(['...', '===', '!==', '**=', '<<=', '>>=', '&&=', '||=', '??=']);
const TWO = new Set(['=>', '==', '!=', '<=', '>=', '&&', '||', '??', '?.', '++', '--', '+=', '-=', '*=', '/=']);
const MAX_READINGS = 8;
const QUERY_METHODS = new Set(['query', 'execute', 'exec', 'prepare', 'raw', 'queryRaw', 'executeRaw', '$queryRawUnsafe', '$executeRawUnsafe', 'unsafe', 'whereRaw', 'orWhereRaw', 'havingRaw', 'orderByRaw', 'groupByRaw', 'joinRaw', 'fromRaw', 'literal']);
const GLOBAL_OBJECTS = new Set(['globalThis', 'global', 'window', 'self']);
const VM_FUNCTIONS = /^(runIn\w*Context|runInThisContext|compileFunction|Script|SourceTextModule)$/;
const SHELL_FUNCTIONS = new Set(['exec', 'execSync']);
const SPAWN_FUNCTIONS = new Set(['spawn', 'spawnSync', 'execFile', 'execFileSync', 'fork']);
const HEADS = new Set(['if', 'while', 'for', 'with']);
const OPEN = { '(': ')', '[': ']', '{': '}' };

/** Line and column of an offset, by binary search over line starts. */
function locator(src) {
  const starts = [0];
  for (let i = 0; i < src.length; i++) if (src.charCodeAt(i) === 10) starts.push(i + 1);
  return (offset) => {
    let lo = 0;
    let hi = starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (starts[mid] <= offset) lo = mid;
      else hi = mid - 1;
    }
    return { line: lo + 1, col: offset - starts[lo] + 1 };
  };
}

// JavaScript ends a line at four characters, not one: code after a lone \r is not in the comment before it
const LINE_END = /[\n\r\u2028\u2029]/g;
const ID_ESCAPE = /\\u(?:\{([0-9a-f]{1,6})\}|([0-9a-f]{4}))/gi;
const ID_START = /[A-Za-z_$\\]|[^\x00-\x7f\s]/;
const ID_PART = /(?:[\w$]|[^\x00-\x7f\s]|\\u\{[0-9a-fA-F]+\}|\\u[0-9a-fA-F]{4})+/y;
const char = (hex) => (parseInt(hex, 16) <= 0x10ffff ? String.fromCodePoint(parseInt(hex, 16)) : '');
/** An identifier as the engine reads it: ev\u0061l is eval. */
const identifier = (text) => (text.includes('\\') ? text.replace(ID_ESCAPE, (_, a, b) => char(a ?? b)) : text);

/**
 * The tokens of a file: { main, others, unsure }. A token is
 * { t: 'id' | 'num' | 'str' | 'tpl' | 'regex' | 'punct' | 'comment', v, at, nl?, dynamic?, head?, inTemplate? }.
 *
 * Where a "/" (or "<!--") can be read in two ways, both readings are followed, side by side, until they agree again
 * (the same place, the same open brackets, the same last tokens) or one of them closes a bracket it never opened, which
 * no program does. main is the likelier reading of the whole file, others the parts read otherwise. A file with more
 * than MAX_READINGS at once is not followed further, and unsure says where: that is a finding of its own, so that
 * code cannot be hidden by making it hard to read. Linear: a scan that finds no end (of a string, a regular
 * expression) is paid from a budget in proportion to the file.
 */
function readings(src) {
  const to = src.length;
  const others = [];
  let unsure = -1;
  const giveUp = (at) => {
    if (unsure === -1) unsure = at;
  };
  let budget = 20 * to + 100_000;
  // the end of the line a place is in, looked for once per line
  let lineFrom = 0;
  let lineTo = -1;
  const lineEnd = (at) => {
    if (at < lineFrom || at > lineTo) {
      LINE_END.lastIndex = at;
      lineFrom = at;
      lineTo = LINE_END.exec(src)?.index ?? to;
    }
    return lineTo;
  };
  /** The end of the string that starts at `at`, or -1 (JSX text such as don't). */
  const stringEnd = (at) => {
    if (budget <= 0) {
      giveUp(at);
      return -1;
    }
    const quote = src[at];
    let i = at + 1;
    while (i < to && src[i] !== quote && src[i] !== '\n' && src[i] !== '\r') i += src[i] !== '\\' ? 1 : src[i + 1] === '\r' && src[i + 2] === '\n' ? 3 : 2;
    if (i < to && src[i] === quote) return i + 1;
    budget -= i - at;
    return -1;
  };
  /** The end of the regular expression that starts at `at`, or -1: one ends on its line, or it is none. */
  const regexEnd = (at) => {
    if (budget <= 0) {
      giveUp(at);
      return -1;
    }
    const end = lineEnd(at);
    let inClass = false;
    let i = at + 1;
    for (; i < end; i++) {
      const c = src[i];
      if (c === '\\') i++;
      else if (c === '[') inClass = true;
      else if (c === ']') inClass = false;
      else if (c === '/' && !inClass) {
        i++;
        while (i < end && /[a-z]/i.test(src[i])) i++;
        return i;
      }
    }
    budget -= end - at;
    return -1;
  };

  // open: the brackets and templates around this place, innermost first (never changed, so readings can share them);
  // braces counts the { since the start of the code it is in (the file, or the inside of a ${})
  const top = { v: '', head: false, up: null, braces: 0, tpl: null, inTemplate: false };
  const main = { i: 0, open: top, last: null, before: null, nl: false, tokens: [], main: true };
  let alive = [main];
  const push = (r, t, v, at) => {
    const tok = { t, v, at };
    if (r.nl) tok.nl = true;
    if (r.open.inTemplate) tok.inTemplate = true;
    r.tokens.push(tok);
    r.before = r.last;
    r.last = tok;
    r.nl = false;
    return tok;
  };
  const isKeyword = (tok, before, names) => tok?.t === 'id' && names.has(tok.v) && before?.v !== '.' && before?.v !== '?.' && before?.v !== '#';
  /** What a "/" here is: [the likelier reading, whether the other is possible]. */
  const slash = ({ last, before, nl }) => {
    if (!last) return ['regex', false];
    if (last.t === 'id') {
      if (isKeyword(last, before, NAMES_OR_KEYWORDS)) return ['regex', true]; // of / 2, where of is a variable
      if (isKeyword(last, before, KEYWORDS_BEFORE_REGEX)) return ['regex', false];
    }
    // let x <new line> /a/.test(b): a statement ends where the next line cannot go on with it
    if (last.t === 'id' || last.t === 'str') return ['divide', nl];
    if (last.t !== 'punct') return ['divide', false];
    if (last.v === ')') return [last.head ? 'regex' : 'divide', false]; // if (a) /b/.test(c), but (a) / b
    if (last.v === ']') return ['divide', false];
    if (last.v === '}') return ['regex', true]; // a block, or an object or function that is divided
    if (last.v === '<' || last.v === '>' || last.v === '++' || last.v === '--') return ['divide', true]; // </p>, i++ / 2
    if (last.v === '!') return ['regex', before?.t === 'id' || before?.v === ')' || before?.v === ']']; // TypeScript's a! / 2
    return ['regex', false];
  };
  const asRegex = (r, end) => {
    push(r, 'regex', src.slice(r.i, end), r.i);
    r.i = end;
  };
  const asDivision = (r) => {
    const op = src[r.i + 1] === '=' ? '/=' : '/';
    push(r, 'punct', op, r.i);
    r.i += op.length;
  };
  /** Another reading from here on, or null when there are too many. */
  const fork = (r) => {
    if (alive.length >= MAX_READINGS) {
      giveUp(r.i);
      return null;
    }
    const other = { ...r, tokens: [], main: false };
    alive.push(other);
    others.push(other.tokens);
    return other;
  };

  /** Read one token (or space, or comment). False when this reading, not the main one, turned out to be impossible. */
  const step = (r) => {
    const { open } = r;
    if (open.v === '`') {
      while (r.i < to) {
        const c = src[r.i];
        if (c === '\\') r.i += 2;
        else if (c === '`') {
          open.tpl.v = src.slice(open.tpl.at, ++r.i);
          r.open = open.up;
          r.last = open.tpl;
          r.before = null;
          r.nl = false;
          return true;
        } else if (c === '$' && src[r.i + 1] === '{') {
          r.i += 2;
          open.tpl.dynamic = true;
          r.open = { v: '${', head: false, up: open, braces: 0, tpl: null, inTemplate: true };
          r.last = r.before = null;
          r.nl = false;
          return true;
        } else r.i++;
      }
      return true;
    }
    const at = r.i;
    const c = src[at];
    if (/\s/.test(c)) {
      if (c === '\n' || c === '\r' || c === '\u2028' || c === '\u2029') r.nl = true;
      r.i++;
    } else if ((c === '/' && src[at + 1] === '/') || (at === 0 && c === '#' && src[1] === '!') || (c === '-' && (r.nl || !r.last) && src.startsWith('-->', at))) {
      r.i = lineEnd(at); // --> at the start of a line is a comment too, in a script
      if (r.main) r.tokens.push({ t: 'comment', v: src.slice(at, r.i), at });
    } else if (c === '/' && src[at + 1] === '*') {
      const end = src.indexOf('*/', at + 2);
      r.i = end === -1 ? to : end + 2;
      if (lineEnd(at) < r.i) r.nl = true;
    } else if (c === '"' || c === "'") {
      const end = stringEnd(at);
      push(r, end === -1 ? 'punct' : 'str', end === -1 ? c : src.slice(at, end), at);
      r.i = end === -1 ? at + 1 : end; // not a string: what follows on the line is read as code
    } else if (c === '`') {
      const tpl = push(r, 'tpl', '`', at);
      tpl.dynamic = false;
      r.open = { v: '`', head: false, up: open, braces: 0, tpl, inTemplate: true };
      r.i++;
    } else if (c === '/') {
      const [likely, either] = slash(r);
      const end = likely === 'regex' || either ? regexEnd(at) : -1;
      if (end === -1) asDivision(r);
      else {
        const other = either ? fork(r) : null;
        if (likely === 'regex') {
          asRegex(r, end);
          if (other) asDivision(other);
        } else {
          asDivision(r);
          if (other) asRegex(other, end);
        }
      }
    } else if (ID_START.test(c)) {
      ID_PART.lastIndex = at;
      const text = ID_PART.exec(src)?.[0] ?? c;
      push(r, 'id', identifier(text), at);
      r.i += text.length;
    } else if (c >= '0' && c <= '9') {
      while (r.i < to && /[\w.]/.test(src[r.i])) r.i++;
      push(r, 'num', src.slice(at, r.i), at);
    } else {
      // <!-- is a comment in a script, and three operators in a module
      if (c === '<' && src.startsWith('<!--', at)) {
        const other = fork(r);
        if (other) other.i = lineEnd(at);
      }
      if (c === '}' && open.braces === 0 && open.inTemplate) {
        // the end of a ${}
        let o = open;
        while (o.v !== '${') o = o.up;
        r.i++;
        r.open = o.up;
        return r.main || o === open;
      }
      const three = src.slice(at, at + 3);
      const two = src.slice(at, at + 2);
      const op = THREE.has(three) ? three : TWO.has(two) ? two : c;
      const { last, before } = r;
      const tok = push(r, 'punct', op, at);
      r.i += op.length;
      if (OPEN[op]) {
        // the parenthesis of if (...), while (...), for (...), for await (...): a statement follows it
        const head = op === '(' && (isKeyword(last, before, HEADS) || (last?.v === 'await' && before?.v === 'for'));
        r.open = { v: op, head, up: open, braces: open.braces + (op === '{' ? 1 : 0), tpl: null, inTemplate: open.inTemplate };
      } else if (op === ')' || op === ']' || op === '}') {
        let o = open;
        while (OPEN[o.v] && OPEN[o.v] !== op) o = o.up; // unbalanced input is tolerated in the main reading
        if (!r.main && o !== open) return false;
        if (OPEN[o.v]) {
          if (o.head) tok.head = true;
          o = o.up;
        } else if (!r.main) return false;
        r.open = o;
      }
    }
    return true;
  };

  const same = (a, b) => a === b || (a !== null && b !== null && a.at === b.at && a.t === b.t && a.v === b.v);
  const agree = (a, b) => a.i === b.i && a.open === b.open && a.nl === b.nl && same(a.last, b.last) && same(a.before, b.before);
  while (alive.length) {
    // the one furthest behind goes first, so that readings meet where they agree again
    let r = alive[0];
    if (alive.length > 1) {
      for (const x of alive) if (x.i < r.i) r = x;
      const twin = alive.find((x) => x !== r && agree(x, r));
      if (twin) {
        const drop = r.main ? twin : r;
        alive = alive.filter((x) => x !== drop);
        continue;
      }
    }
    if (r.i >= to || !step(r)) alive = alive.filter((x) => x !== r);
  }
  for (let o = main.open; o; o = o.up) if (o.tpl) o.tpl.v = src.slice(o.tpl.at);
  return { main: main.tokens, others, unsure };
}

/** For each opening bracket token, the index of its closing one (one pass with a stack). */
function bracketMatches(code) {
  const match = new Int32Array(code.length).fill(-1);
  const stack = [];
  for (let k = 0; k < code.length; k++) {
    if (code[k].t !== 'punct') continue;
    const v = code[k].v;
    if (OPEN[v]) stack.push(k);
    else if (v === ')' || v === ']' || v === '}') {
      while (stack.length && OPEN[code[stack[stack.length - 1]].v] !== v) stack.pop(); // tolerate unbalanced input
      if (stack.length) match[stack.pop()] = k;
    }
  }
  return match;
}

/** The value of a string literal, its escapes read: 'child\x5fprocess' is child_process. */
const unescape = (text) =>
  text.includes('\\') ? text.replace(/\\(?:x([0-9a-fA-F]{2})|u\{([0-9a-fA-F]{1,6})\}|u([0-9a-fA-F]{4})|([0-3]?[0-7]{1,2})|(\r\n|[\s\S]))/g, (_, x, u, v, octal, other) => (octal ? String.fromCharCode(parseInt(octal, 8)) : other === undefined ? char(x ?? u ?? v) : ({ n: '\n', r: '\r', t: '\t', b: '\b', f: '\f', v: '\v' })[other] ?? (/^[\r\n\u2028\u2029]/.test(other) ? '' : other))) : text;
const stringValue = (tok) => (tok?.t === 'str' || (tok?.t === 'tpl' && !tok.dynamic) ? unescape(tok.v.slice(1, -1)) : null);
const isModule = (name, mod) => name === mod || name === `node:${mod}`;
const trackedModule = (mod) => (isModule(mod, 'vm') ? 'vm' : isModule(mod, 'child_process') ? 'child_process' : /^lodash(-es|\.template|\/template)?$/.test(mod) ? 'lodash' : null);

/**
 * Names a file binds to vm, child_process, and lodash: import declarations, require() bindings and destructuring,
 * with renames. Returns { fns: Map(local → [module, exported]), namespaces: Map(local → module), boundAt: Map(local →
 * [first, last] token of the declaration that binds it) }: a finding through a name depends on that declaration too.
 */
function importedNames(code, match) {
  const fns = new Map();
  const namespaces = new Map();
  const boundAt = new Map();
  const openerOf = new Map();
  for (let k = 0; k < code.length; k++) if (match[k] > 0) openerOf.set(match[k], k);
  let declaration = null;
  const bind = (map, local, value) => {
    map.set(local, value);
    boundAt.set(local, declaration);
  };
  const bindSpecifiers = (open, close, mod, sep) => {
    // { a, b as c } (import) or { a, b: c } (destructuring)
    for (let j = open + 1; j < close; j++) {
      if (code[j].t !== 'id') continue;
      const exported = code[j].v;
      let local = exported;
      if (code[j + 1]?.v === sep && code[j + 2]?.t === 'id') {
        local = code[j + 2].v;
        j += 2;
      }
      bind(fns, local, [mod, exported]);
    }
  };
  for (let k = 0; k < code.length; k++) {
    const tok = code[k];
    // import x from 'm' / import * as x from 'm' / import { a as b } from 'm' / import x, { a } from 'm'
    if (tok.t === 'id' && tok.v === 'import' && code[k + 1]?.v !== '(' && code[k + 1]?.v !== '.') {
      let j = k + 1;
      while (j < code.length && code[j].v !== 'from' && code[j].t !== 'str' && code[j].v !== ';' && code[j].v !== '=' && code[j].v !== 'import') j++;
      const spec = stringValue(code[j]?.v === 'from' ? code[j + 1] : null) ?? '';
      const mod = trackedModule(spec);
      if (!mod) {
        k = j - 1; // read once: a file of nothing but "import a" is not read again from each of them
        continue;
      }
      declaration = [tok, code[j + 1]];
      for (let m = k + 1; m < j; m++) {
        if (code[m].v === '{') {
          const close = match[m] > m ? match[m] : j;
          bindSpecifiers(m, close, mod, 'as');
          m = close;
        } else if (code[m].v === '*' && code[m + 1]?.v === 'as' && code[m + 2]?.t === 'id') {
          bind(namespaces, code[m + 2].v, mod);
          m += 2;
        } else if (code[m].t === 'id' && code[m].v !== 'type') {
          if (mod === 'lodash' && /template$/.test(spec)) bind(fns, code[m].v, [mod, 'template']);
          else bind(namespaces, code[m].v, mod);
        }
      }
    }
    // const x = require('m') / const { a: b } = require('m')
    if (tok.t === 'id' && tok.v === 'require' && code[k + 1]?.v === '(' && code[k + 3]?.v === ')' && code[k - 1]?.v === '=') {
      const spec = stringValue(code[k + 2]) ?? '';
      const mod = trackedModule(spec);
      if (!mod) continue;
      const lhs = code[k - 2];
      if (lhs?.t === 'id') {
        declaration = [lhs, code[k + 3]];
        if (mod === 'lodash' && /template$/.test(spec)) bind(fns, lhs.v, [mod, 'template']);
        else bind(namespaces, lhs.v, mod);
      } else if (lhs?.v === '}') {
        const open = openerOf.get(k - 2) ?? k - 2;
        declaration = [code[open], code[k + 3]];
        bindSpecifiers(open, k - 2, mod, ':');
      }
    }
  }
  return { fns, namespaces, boundAt };
}

/**
 * Findings in one file's source: [{ rule, line, col, message, span, binding? }]. Lines marked
 * `lootless-ignore <rule>` (on the line or the one above) are skipped. A finding depends on more than its line: span is
 * [first, last] line of the expression, from its start to the end of the call (the arguments decide most rules), and
 * binding, when the sink was reached through an imported or required name, is [first, last] line of the declaration
 * that bound it. `lootless-check --since` counts a finding as new when any of these lines changed.
 */
export function checkSource(src, { ignored: onIgnored } = {}) {
  const pos = locator(src);
  const { main: tokens, others: again, unsure } = readings(src);
  const ignored = new Map(); // line → Map(rule → { line of the comment, reason })
  for (const tok of tokens) {
    if (tok.t !== 'comment') continue;
    const m = /lootless-ignore\s+([\w-]+(?:\s*,\s*[\w-]+)*)\s*:\s*(\S.*)/.exec(tok.v);
    if (!m) continue;
    const { line } = pos(tok.at);
    const rules = m[1].split(/\s*,\s*/);
    for (const l of [line, line + 1]) {
      if (!ignored.has(l)) ignored.set(l, new Map());
      for (const rule of rules) if (!ignored.get(l).has(rule)) ignored.get(l).set(rule, { line, reason: m[2] });
    }
  }
  const code = tokens.filter((t) => t.t !== 'comment');
  const match = bracketMatches(code);
  const names = importedNames(code, match);
  const parts = again.map((part) => [part, bracketMatches(part)]);
  // a name bound in a part that is read in two ways counts too
  for (const [part, partMatch] of parts) {
    const more = importedNames(part, partMatch);
    for (const key of ['fns', 'namespaces', 'boundAt']) for (const [name, value] of more[key]) if (!names[key].has(name)) names[key].set(name, value);
  }
  const findings = [];
  const seen = new Set();
  const context = { pos, ignored, names, findings, seen, onIgnored };
  analyze(code, match, context);
  for (const [part, partMatch] of parts) analyze(part, partMatch, context);
  if (unsure !== -1) {
    const { line, col } = pos(unsure);
    // any change after that place may be what cannot be read
    findings.push({ rule: 'unreadable', line, col, message: RULES.unreadable, span: [line, pos(src.length).line] });
  }
  return again.length || unsure !== -1 ? findings.sort((a, b) => a.line - b.line || a.col - b.col) : findings;
}

/** Findings in one reading of the code, added to context.findings. */
function analyze(code, match, { pos, ignored, names: { fns, namespaces, boundAt }, findings, seen, onIgnored }) {
  // what the finding at code[k] depends on besides its token: from the start of its expression to the end of its call,
  // and the declaration of the name it was reached through
  let span = null;
  const report = (rule, tok) => {
    const { line, col } = pos(tok.at);
    const key = `${rule}:${line}:${col}`;
    if (seen.has(key)) return;
    seen.add(key);
    const finding = { rule, line, col, message: RULES[rule], span: [Math.min(line, pos(span.first.at).line), Math.max(line, pos(span.last.at).line)] };
    if (span.binding) finding.binding = [pos(span.binding[0].at).line, pos(span.binding[1].at).line];
    const mark = ignored.get(line)?.get(rule);
    if (!mark) findings.push(finding);
    else onIgnored?.({ ...finding, span: [Math.min(mark.line, finding.span[0]), finding.span[1]], reason: mark.reason });
  };
  // What the rules ask about a range of tokens (an argument, with all that is nested in it), as counts up to each token:
  // read once, however deep calls are nested in each other's arguments.
  const n = code.length;
  const upTo = { own: new Int32Array(n + 1), text: new Int32Array(n + 1), plus: new Int32Array(n + 1), id: new Int32Array(n + 1), unsafe: new Int32Array(n + 1) };
  const recent = []; // the last three tokens that are not inside a template
  for (let k = 0; k < n; k++) {
    for (const c of Object.values(upTo)) c[k + 1] = c[k];
    const t = code[k];
    if (t.inTemplate) continue;
    upTo.own[k + 1]++;
    if (t.t === 'str' || t.t === 'tpl') upTo.text[k + 1]++;
    if (t.v === '+') upTo.plus[k + 1]++;
    if (t.t === 'id') upTo.id[k + 1]++;
    if (t.t === 'tpl' && t.dynamic) {
      // a template with ${}, untagged or under a tag that does not bind values
      const [third, second, tag] = [recent.at(-3), recent.at(-2), recent.at(-1)];
      const prismaSql = tag?.v === 'sql' && second?.v === '.' && third?.v === 'Prisma';
      const plainSql = tag?.v === 'sql' && tag.t === 'id' && second?.v !== '.';
      if (!plainSql && !prismaSql) upTo.unsafe[k + 1]++;
    }
    recent.push(t);
    if (recent.length > 3) recent.shift();
  }
  const count = (what, [from, to]) => upTo[what][to] - upTo[what][from];
  const closeOf = (open) => (match[open] === -1 ? n : match[open]);
  // the first comma at or after each token, nested brackets jumped over: found once, from the end
  const comma = new Int32Array(n + 1).fill(n);
  for (let k = n - 1; k >= 0; k--) {
    const t = code[k];
    if (t.t === 'punct' && t.v === ',' && !t.inTemplate) comma[k] = k;
    else comma[k] = t.t === 'punct' && OPEN[t.v] && match[k] > k ? comma[match[k] + 1] : comma[k + 1];
  }
  /** The first argument of the call that opens at `open`, as a range. */
  const firstArg = (open) => [open + 1, Math.max(open + 1, Math.min(comma[open + 1], closeOf(open)))];
  const literal = (range) => {
    if (count('own', range) !== 1) return false;
    for (let k = range[0]; k < range[1]; k++) if (!code[k].inTemplate) return stringValue(code[k]) !== null;
    return false;
  };
  // built from pieces: such a template, or + with a non-literal
  const built = (range) => count('unsafe', range) > 0 || (count('plus', range) > 0 && count('text', range) > 0 && count('id', range) > 0);
  // where `shell: <not false>` stands; each is reported once, by the outermost call around it
  const shells = [];
  for (let k = 0; k + 2 < n; k++) if (code[k].v === 'shell' && code[k + 1].v === ':' && code[k + 2].v !== 'false') shells.push(k);
  let shellFrom = 0;

  // require('m').name( → 'm'
  const requiredBefore = (dotAt) => {
    const close = dotAt - 1;
    if (code[close]?.v !== ')' || code[close - 2]?.v !== '(' || code[close - 3]?.v !== 'require') return null;
    return trackedModule(stringValue(code[close - 1]) ?? '');
  };

  // what a member is read from, given its last token: a name, also in parentheses of its own, (globalThis).eval
  const ownerAt = (k) => {
    if (code[k]?.v !== ')' || code[k - 1]?.t !== 'id' || code[k - 2]?.v !== '(') return code[k] ?? null;
    const callee = code[k - 3];
    return callee?.t === 'id' && !KEYWORDS_BEFORE_REGEX.has(callee.v) ? code[k] : code[k - 1];
  };

  for (let k = 0; k < code.length; k++) {
    const tok = code[k];
    const prev = code[k - 1];
    let name = tok.t === 'id' ? tok.v : null;
    let member = prev?.v === '.' || prev?.v === '?.';
    let owner = member ? ownerAt(k - 2) : null;
    let callAt = -1;
    // obj['exec'](...), obj?.[`exec`]?.(...)
    const computed = !name && prev?.v === '[' && prev.t === 'punct' && code[k + 1]?.v === ']' ? stringValue(tok) : null;
    if (computed !== null) {
      owner = ownerAt(code[k - 2]?.v === '?.' ? k - 3 : k - 2);
      if (owner?.t !== 'id' && owner?.v !== ')') continue;
      name = computed;
      member = true;
      if (code[k + 2]?.v === '(') callAt = k + 2;
      else if (code[k + 2]?.v === '?.' && code[k + 3]?.v === '(') callAt = k + 3;
    } else if (name) {
      const next = code[k + 1];
      if (next?.v === '(') callAt = k + 1;
      else if (next?.v === '?.' && code[k + 2]?.v === '(') callAt = k + 2;
    }
    if (!name) continue;
    const ownerModule = member ? (owner?.t === 'id' ? namespaces.get(owner.v) : null) ?? requiredBefore(k - 1) : null;
    // a declaration of that name (get <new line> eval(x) is none: a variable called get, and a call)
    if (prev?.t === 'id' && ['function', 'class', 'const', 'let', 'var', 'get', 'set', 'async', 'export'].includes(prev.v) && !tok.nl) continue;
    // an object key ({ eval: 1 }), not a use
    if (tok.t === 'id' && code[k + 1]?.v === ':' && (prev?.v === '{' || prev?.v === ',')) continue;
    // a method definition (name(...) { ... }), not a call and then a block, which only a new line can separate
    if (callAt > 0 && !member && match[callAt] > 0 && code[match[callAt] + 1]?.v === '{' && !code[match[callAt] + 1].nl && ['{', ';', '}', ',', 'static', '*', undefined].includes(prev?.v)) continue;
    const ownerIsGlobal = member && owner?.t === 'id' && GLOBAL_OBJECTS.has(owner.v);
    const [importedModule, importedName] = member ? [] : (fns.get(name) ?? []);
    const viaRequire = member && !(owner?.t === 'id' && namespaces.has(owner.v)) && requiredBefore(k - 1);
    span = {
      first: viaRequire ? code[k - 5] : member && owner ? owner : tok,
      // (0, eval)(x): the call after the parenthesis that holds the name
      last: callAt > 0 ? code[match[callAt] > callAt ? match[callAt] : code.length - 1] : code[k + 1]?.v === ')' && code[k + 2]?.v === '(' && match[k + 2] > k + 2 ? code[match[k + 2]] : tok,
      binding: (importedModule ? boundAt.get(name) : member && owner?.t === 'id' && namespaces.has(owner.v) ? boundAt.get(owner.v) : null) ?? null,
    };

    if (name === 'eval' && (!member || ownerIsGlobal)) report('eval', tok); // a call, (0, eval)(...), or eval as a value
    else if (name === 'Function' && (!member || ownerIsGlobal) && (callAt > 0 || prev?.v === 'new')) report('function-constructor', tok);
    else if (name === 'constructor' && member && callAt > 0 && code[k - 2]?.v === 'constructor' && (code[k - 3]?.v === '.' || code[k - 3]?.v === '?.')) report('function-constructor', tok);
    else if (name === '_compile' && member && callAt > 0) report('module-compile', tok);
    else if ((ownerModule === 'vm' || (member && owner?.v === 'vm')) && VM_FUNCTIONS.test(name)) report('vm', tok);
    else if (importedModule === 'vm' && VM_FUNCTIONS.test(importedName)) report('vm', tok);
    else if (callAt > 0 && ((importedModule === 'child_process' && SHELL_FUNCTIONS.has(importedName)) || (!member && !importedModule && SHELL_FUNCTIONS.has(name)) || (member && (ownerModule === 'child_process' || /^(child_process|cp|childProcess)$/.test(owner?.v ?? '')) && SHELL_FUNCTIONS.has(name)))) {
      if (!literal(firstArg(callAt))) report('shell-injection', tok);
    } else if (callAt > 0 && SPAWN_FUNCTIONS.has(importedModule === 'child_process' ? importedName : name)) {
      while (shellFrom < shells.length && shells[shellFrom] < callAt) shellFrom++;
      for (; shellFrom < shells.length && shells[shellFrom] + 2 < closeOf(callAt); shellFrom++) report('shell-option', code[shells[shellFrom]]);
    } else if (member && QUERY_METHODS.has(name) && callAt > 0) {
      if (built(firstArg(callAt))) report('sql-concat', tok);
    } else if (name === 'unsafeRaw' && callAt > 0) {
      if (!literal(firstArg(callAt))) report('unsafe-raw', tok);
    } else if ((name === 'import' || name === 'require') && callAt > 0 && (!member || (name === 'require' && owner?.v === 'module'))) {
      const first = firstArg(callAt);
      if (first[1] > first[0] && !literal(first)) report('dynamic-load', tok);
    } else if (callAt > 0 && ((name === 'template' && member && (/^(_|lodash)$/.test(owner?.v ?? '') || ownerModule === 'lodash')) || (importedModule === 'lodash' && importedName === 'template'))) {
      report('lodash-template', tok);
    }
  }
}

export const rules = RULES;
