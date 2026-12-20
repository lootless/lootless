// lootless-check: find the code sinks that turn input into code, commands, queries, or markup, before the app runs.
//
// Runtime protections (lockdown, lootless-start) refuse these steps when they happen; this finds them in the source,
// where the fix belongs. It is a lexical check, not a type-aware analysis: it reads tokens (comments and string contents
// are skipped; code inside ${} is code) and follows the names a file imports from vm, child_process, and lodash. A
// finding is something to review, not proof of a bug; a reviewed line is marked with
// `// lootless-ignore <rule>: <reason>` on it or on the line above. Linear in the size of the file.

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
};

const KEYWORDS_BEFORE_REGEX = new Set(['return', 'typeof', 'instanceof', 'in', 'of', 'new', 'delete', 'void', 'throw', 'case', 'do', 'else', 'yield', 'await']);
const QUERY_METHODS = new Set(['query', 'execute', 'exec', 'prepare', 'raw', 'queryRaw', 'executeRaw', '$queryRawUnsafe', '$executeRawUnsafe', 'unsafe', 'whereRaw', 'orWhereRaw', 'havingRaw', 'orderByRaw', 'groupByRaw', 'joinRaw', 'fromRaw', 'literal']);
const GLOBAL_OBJECTS = new Set(['globalThis', 'global', 'window', 'self']);
const VM_FUNCTIONS = /^(runIn\w*Context|runInThisContext|compileFunction|Script|SourceTextModule)$/;
const SHELL_FUNCTIONS = new Set(['exec', 'execSync']);
const SPAWN_FUNCTIONS = new Set(['spawn', 'spawnSync', 'execFile', 'execFileSync', 'fork']);
const MAX_NESTING = 64;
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

/**
 * The end of a template literal starting at `start` (a backtick), and its top-level ${} expressions as [from, to)
 * ranges. Iterative: templates nested inside expressions are skipped over with a stack, not by recursion.
 */
function scanTemplate(src, start, to) {
  const parts = [];
  const stack = ['tpl']; // 'tpl', or a brace depth for an expression
  let i = start + 1;
  let partFrom = -1;
  while (i < to && stack.length) {
    const top = stack[stack.length - 1];
    const c = src[i];
    if (top === 'tpl') {
      if (c === '\\') i += 2;
      else if (c === '`') {
        stack.pop();
        i++;
      } else if (c === '$' && src[i + 1] === '{') {
        stack.push(1);
        if (stack.length === 2) partFrom = i + 2;
        i += 2;
      } else i++;
    } else if (c === '{') {
      stack[stack.length - 1]++;
      i++;
    } else if (c === '}') {
      stack[stack.length - 1]--;
      if (stack[stack.length - 1] === 0) {
        stack.pop();
        if (stack.length === 1) parts.push([partFrom, i]);
      }
      i++;
    } else if (c === '`') {
      stack.push('tpl');
      i++;
    } else if (c === '"' || c === "'") {
      i++;
      while (i < to && src[i] !== c && src[i] !== '\n') i += src[i] === '\\' ? 2 : 1;
      i++;
    } else if (c === '/' && src[i + 1] === '/') {
      while (i < to && src[i] !== '\n') i++;
    } else if (c === '/' && src[i + 1] === '*') {
      const end = src.indexOf('*/', i + 2);
      i = end === -1 || end > to ? to : end + 2;
    } else i++;
  }
  return { end: Math.min(i, to), parts, dynamic: parts.length > 0 };
}

/** Tokens of src[from, to): { t: 'id' | 'num' | 'str' | 'tpl' | 'regex' | 'punct' | 'comment', v, at, dynamic?, inTemplate? } */
function tokenize(src, from = 0, to = src.length, depth = 0, tokens = [], inTemplate = false) {
  let i = from;
  const startLen = tokens.length;
  const lastCode = () => {
    for (let k = tokens.length - 1; k >= startLen; k--) if (tokens[k].t !== 'comment') return tokens[k];
    return null;
  };
  const push = (t, v, at, extra) => tokens.push({ t, v, at, ...(inTemplate ? { inTemplate } : {}), ...extra });
  const regexAllowed = () => {
    const prev = lastCode();
    if (!prev) return true;
    if (prev.t === 'id') return KEYWORDS_BEFORE_REGEX.has(prev.v);
    if (prev.t !== 'punct') return false;
    if (prev.v === '<') return false; // JSX closing tag: </p>
    return !(prev.v === ')' || prev.v === ']' || prev.v === '}');
  };
  while (i < to) {
    const c = src[i];
    if (c === ' ' || c === '\t' || c === '\n' || c === '\r' || c === '\f' || c === '\v' || c === '\u00a0' || c === '\ufeff') {
      i++;
    } else if (c === '/' && src[i + 1] === '/') {
      let end = src.indexOf('\n', i);
      if (end === -1 || end > to) end = to;
      push('comment', src.slice(i, end), i);
      i = end;
    } else if (c === '/' && src[i + 1] === '*') {
      const end = src.indexOf('*/', i + 2);
      i = end === -1 || end > to ? to : end + 2;
    } else if (c === '"' || c === "'") {
      // an unterminated string (JSX text such as don't) ends at the line end, which is not consumed
      const start = i;
      i++;
      while (i < to && src[i] !== c && src[i] !== '\n') i += src[i] === '\\' ? 2 : 1;
      if (src[i] === c) i++;
      push('str', src.slice(start, i), start);
    } else if (c === '`') {
      const { end, parts, dynamic } = scanTemplate(src, i, to);
      push('tpl', src.slice(i, end), i, { dynamic });
      // the code inside ${} is code; beyond MAX_NESTING levels it is not read (deep nesting does not crash)
      if (depth < MAX_NESTING) for (const [a, b] of parts) tokenize(src, a, b, depth + 1, tokens, true);
      i = end;
    } else if (c === '/' && regexAllowed()) {
      const start = i;
      i++;
      let inClass = false;
      while (i < to && src[i] !== '\n') {
        if (src[i] === '\\') i += 2;
        else if (src[i] === '[') {
          inClass = true;
          i++;
        } else if (src[i] === ']') {
          inClass = false;
          i++;
        } else if (src[i] === '/' && !inClass) break;
        else i++;
      }
      if (src[i] === '/') i++;
      while (i < to && /[a-z]/i.test(src[i])) i++;
      push('regex', src.slice(start, i), start);
    } else if (/[A-Za-z_$\u0080-\uffff]/.test(c)) {
      const start = i;
      while (i < to && /[\w$\u0080-\uffff]/.test(src[i])) i++;
      push('id', src.slice(start, i), start);
    } else if (c >= '0' && c <= '9') {
      const start = i;
      while (i < to && /[\w.]/.test(src[i])) i++;
      push('num', src.slice(start, i), start);
    } else {
      const three = src.slice(i, i + 3);
      const two = src.slice(i, i + 2);
      const op = ['...', '===', '!==', '**=', '<<=', '>>=', '&&=', '||=', '??='].includes(three) ? three : ['=>', '==', '!=', '<=', '>=', '&&', '||', '??', '?.', '++', '--', '+=', '-=', '*=', '/='].includes(two) ? two : c;
      push('punct', op, i);
      i += op.length;
    }
  }
  return tokens;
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

const stringValue = (tok) => (tok?.t === 'str' ? tok.v.slice(1, -1) : tok?.t === 'tpl' && !tok.dynamic ? tok.v.slice(1, -1) : null);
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
      while (j < code.length && code[j].v !== 'from' && code[j].t !== 'str' && code[j].v !== ';') j++;
      const spec = stringValue(code[j]?.v === 'from' ? code[j + 1] : null) ?? '';
      const mod = trackedModule(spec);
      if (!mod) continue;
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
        let open = k - 2;
        while (open > 0 && match[open] !== k - 2) open--;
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
export function checkSource(src) {
  const pos = locator(src);
  const tokens = tokenize(src);
  const ignored = new Map(); // line → rules
  for (const tok of tokens) {
    if (tok.t !== 'comment') continue;
    const m = /lootless-ignore\s+([\w-]+(?:\s*,\s*[\w-]+)*)/.exec(tok.v);
    if (!m) continue;
    const { line } = pos(tok.at);
    const rules = m[1].split(/\s*,\s*/);
    for (const l of [line, line + 1]) ignored.set(l, [...(ignored.get(l) ?? []), ...rules]);
  }
  const code = tokens.filter((t) => t.t !== 'comment');
  const match = bracketMatches(code);
  const { fns, namespaces, boundAt } = importedNames(code, match);
  const findings = [];
  const seen = new Set();
  // what the finding at code[k] depends on besides its token: from the start of its expression to the end of its call,
  // and the declaration of the name it was reached through
  let span = null;
  const report = (rule, tok) => {
    const { line, col } = pos(tok.at);
    if (ignored.get(line)?.includes(rule)) return;
    const key = `${rule}:${line}:${col}`;
    if (seen.has(key)) return;
    seen.add(key);
    const finding = { rule, line, col, message: RULES[rule], span: [Math.min(line, pos(span.first.at).line), Math.max(line, pos(span.last.at).line)] };
    if (span.binding) finding.binding = [pos(span.binding[0].at).line, pos(span.binding[1].at).line];
    findings.push(finding);
  };
  // the tokens of a call's first argument (nested brackets included, jumped over in one step)
  const firstArg = (open) => {
    const close = match[open] === -1 ? code.length : match[open];
    const out = [];
    for (let k = open + 1; k < close; k++) {
      if (code[k].v === ',' && !code[k].inTemplate) break;
      out.push(code[k]);
      if (code[k].t === 'punct' && OPEN[code[k].v] && match[k] > k) {
        for (let j = k + 1; j <= match[k]; j++) out.push(code[j]);
        k = match[k];
      }
    }
    return out;
  };
  const allArgs = (open) => code.slice(open + 1, match[open] === -1 ? code.length : match[open]);
  const own = (toks) => toks.filter((t) => !t.inTemplate);
  const literal = (toks) => {
    const o = own(toks);
    return o.length === 1 && stringValue(o[0]) !== null;
  };
  // built from pieces: a template with ${} untagged or under a tag that does not bind values, or + with a non-literal
  const built = (toks) => {
    const o = own(toks);
    for (let i = 0; i < o.length; i++) {
      if (o[i].t !== 'tpl' || !o[i].dynamic) continue;
      const tag = o[i - 1];
      const prismaSql = tag?.v === 'sql' && o[i - 2]?.v === '.' && o[i - 3]?.v === 'Prisma';
      const plainSql = tag?.v === 'sql' && tag.t === 'id' && o[i - 2]?.v !== '.';
      if (!plainSql && !prismaSql) return true;
    }
    return o.some((t) => t.v === '+') && o.some((t) => t.t === 'str' || t.t === 'tpl') && o.some((t) => t.t === 'id');
  };
  // require('m').name( → 'm'
  const requiredBefore = (dotAt) => {
    const close = dotAt - 1;
    if (code[close]?.v !== ')' || code[close - 2]?.v !== '(' || code[close - 3]?.v !== 'require') return null;
    return trackedModule(stringValue(code[close - 1]) ?? '');
  };

  for (let k = 0; k < code.length; k++) {
    const tok = code[k];
    const prev = code[k - 1];
    let name = tok.t === 'id' ? tok.v : null;
    let member = prev?.v === '.' || prev?.v === '?.';
    let owner = member ? code[k - 2] : null;
    let ownerModule = member ? (owner?.t === 'id' ? namespaces.get(owner.v) : null) ?? requiredBefore(k - 1) : null;
    let callAt = -1;
    // obj['exec'](...)
    if (tok.t === 'str' && prev?.v === '[' && code[k + 1]?.v === ']' && code[k - 2]?.t === 'id') {
      name = stringValue(tok);
      member = true;
      owner = code[k - 2];
      ownerModule = namespaces.get(owner.v) ?? null;
      if (code[k + 2]?.v === '(') callAt = k + 2;
    } else if (name) {
      const next = code[k + 1];
      if (next?.v === '(') callAt = k + 1;
      else if (next?.v === '?.' && code[k + 2]?.v === '(') callAt = k + 2;
    }
    if (!name) continue;
    if (prev?.t === 'id' && ['function', 'class', 'const', 'let', 'var', 'get', 'set', 'async', 'export'].includes(prev.v)) continue;
    // an object key ({ eval: 1 }), not a use
    if (tok.t === 'id' && code[k + 1]?.v === ':' && (prev?.v === '{' || prev?.v === ',')) continue;
    // a method definition (name(...) { ... }), not a call
    if (callAt > 0 && !member && match[callAt] > 0 && code[match[callAt] + 1]?.v === '{' && ['{', ';', '}', ',', 'static', '*', undefined].includes(prev?.v)) continue;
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
      const args = allArgs(callAt);
      for (let j = 0; j + 2 < args.length; j++) if (args[j].v === 'shell' && args[j + 1].v === ':' && args[j + 2].v !== 'false') report('shell-option', args[j]);
    } else if (member && QUERY_METHODS.has(name) && callAt > 0) {
      if (built(firstArg(callAt))) report('sql-concat', tok);
    } else if (name === 'unsafeRaw' && callAt > 0) {
      if (!literal(firstArg(callAt))) report('unsafe-raw', tok);
    } else if ((name === 'import' || name === 'require') && callAt > 0 && (!member || (name === 'require' && owner?.v === 'module'))) {
      const first = firstArg(callAt);
      if (first.length && !literal(first)) report('dynamic-load', tok);
    } else if (callAt > 0 && ((name === 'template' && member && (/^(_|lodash)$/.test(owner?.v ?? '') || ownerModule === 'lodash')) || (importedModule === 'lodash' && importedName === 'template'))) {
      report('lodash-template', tok);
    }
  }
  return findings;
}

export const rules = RULES;
