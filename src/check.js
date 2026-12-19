// lootless-check: find the code sinks that turn input into code, commands, queries, or markup, before the app runs.
//
// Runtime protections (lockdown, lootless-start) refuse these steps when they happen; this finds them in the source,
// where the fix belongs. It is a lexical check, not a type-aware analysis: it reads tokens (comments and string contents
// are skipped) and flags calls whose argument is not a plain literal. A finding is something to review, not proof of a
// bug; a reviewed line is marked with `// lootless-ignore <rule>: <reason>` on it or on the line above.

const RULES = {
  eval: 'eval() runs a string as code: parse the data instead (JSON.parse, a schema)',
  'function-constructor': 'Function() builds code from a string: precompile at startup, or avoid it',
  vm: 'vm compiles and runs code from strings, and is not a security boundary: use an isolation tier',
  'shell-injection': 'a shell command built from a value: use execFile/spawn with an argument array, without a shell',
  'shell-option': 'shell: true runs the command through a shell: pass an argument array without it',
  'sql-concat': 'a query built with a template or +: use the sql`` tag so values are bound parameters',
  'unsafe-raw': 'unsafeRaw() of a value that is not a literal: build markup with html`` (it escapes values)',
  'dynamic-load': 'import() or require() of a value that is not a literal: map allowed names to modules',
  'lodash-template': '_.template() compiles a string into code with its own Function reference (lockdown cannot refuse it): precompile templates from files at startup, never from input',
};

const KEYWORDS_BEFORE_REGEX = new Set(['return', 'typeof', 'instanceof', 'in', 'of', 'new', 'delete', 'void', 'throw', 'case', 'do', 'else', 'yield', 'await']);
const QUERY_METHODS = new Set(['query', 'execute', 'prepare', 'raw', 'queryRaw', 'executeRaw', '$queryRawUnsafe', '$executeRawUnsafe', 'unsafe']);

/** Tokens: { t: 'id' | 'num' | 'str' | 'tpl' | 'regex' | 'punct', v, line, col, dynamic? (a template with ${}) } */
function tokenize(src) {
  const tokens = [];
  let i = 0;
  let line = 1;
  let lineStart = 0;
  const push = (t, v, start, extra) => tokens.push({ t, v, line, col: start - lineStart + 1, ...extra });
  const regexAllowed = () => {
    const prev = tokens.findLast((t) => t.t !== 'comment');
    if (!prev) return true;
    if (prev.t === 'id') return KEYWORDS_BEFORE_REGEX.has(prev.v);
    if (prev.t === 'num' || prev.t === 'str' || prev.t === 'tpl' || prev.t === 'regex') return false;
    return !(prev.v === ')' || prev.v === ']' || prev.v === '}');
  };
  const newline = (at) => {
    line++;
    lineStart = at + 1;
  };
  // A template literal from its opening backtick; returns the index after it and whether it has ${} parts
  const template = (start) => {
    let j = start + 1;
    let dynamic = false;
    const parts = []; // [from, to) of each ${} expression
    while (j < src.length && src[j] !== '`') {
      if (src[j] === '\\') j += 2;
      else if (src[j] === '$' && src[j + 1] === '{') {
        dynamic = true;
        let depth = 1;
        j += 2;
        const from = j;
        while (j < src.length && depth > 0) {
          const c = src[j];
          if (c === '{') depth++;
          else if (c === '}') depth--;
          else if (c === '`') {
            j = template(j).end - 1;
          } else if (c === '"' || c === "'") {
            const q = c;
            j++;
            while (j < src.length && src[j] !== q) j += src[j] === '\\' ? 2 : 1;
          } else if (c === '\n') newline(j);
          j++;
        }
        parts.push([from, j - 1]);
      } else {
        if (src[j] === '\n') newline(j);
        j++;
      }
    }
    return { end: j + 1, dynamic, parts };
  };
  while (i < src.length) {
    const c = src[i];
    if (c === '\n') {
      newline(i);
      i++;
    } else if (/\s/.test(c)) {
      i++;
    } else if (c === '/' && src[i + 1] === '/') {
      const end = src.indexOf('\n', i);
      push('comment', src.slice(i, end === -1 ? src.length : end), i);
      i = end === -1 ? src.length : end;
    } else if (c === '/' && src[i + 1] === '*') {
      const end = src.indexOf('*/', i + 2);
      const stop = end === -1 ? src.length : end + 2;
      for (let k = i; k < stop; k++) if (src[k] === '\n') newline(k);
      i = stop;
    } else if (c === '"' || c === "'") {
      const start = i;
      i++;
      while (i < src.length && src[i] !== c && src[i] !== '\n') i += src[i] === '\\' ? 2 : 1;
      i++;
      push('str', src.slice(start, i), start);
    } else if (c === '`') {
      const start = i;
      const startLine = line;
      const startCol = i - lineStart + 1;
      const { end, dynamic, parts } = template(i);
      tokens.push({ t: 'tpl', v: src.slice(start, end), line: startLine, col: startCol, dynamic });
      // the code inside ${} is code: tokenized in place, with positions in this file
      for (const [from, to] of parts) {
        const before = src.slice(0, from);
        const partLine = before.split('\n').length;
        const partCol = from - before.lastIndexOf('\n');
        for (const tok of tokenize(src.slice(from, to))) {
          tokens.push({ ...tok, line: tok.line + partLine - 1, col: tok.line === 1 ? tok.col + partCol - 1 : tok.col, inTemplate: true });
        }
      }
      i = end;
    } else if (c === '/' && regexAllowed()) {
      const start = i;
      i++;
      let inClass = false;
      while (i < src.length && src[i] !== '\n') {
        if (src[i] === '\\') i += 2;
        else if (src[i] === '[') inClass = true, i++;
        else if (src[i] === ']') inClass = false, i++;
        else if (src[i] === '/' && !inClass) break;
        else i++;
      }
      i++;
      while (/[a-z]/i.test(src[i] ?? '')) i++;
      push('regex', src.slice(start, i), start);
    } else if (/[A-Za-z_$\u0080-\uffff]/.test(c)) {
      const start = i;
      while (i < src.length && /[\w$\u0080-\uffff]/.test(src[i])) i++;
      push('id', src.slice(start, i), start);
    } else if (/\d/.test(c)) {
      const start = i;
      while (i < src.length && /[\w.]/.test(src[i])) i++;
      push('num', src.slice(start, i), start);
    } else {
      const start = i;
      const three = src.slice(i, i + 3);
      const two = src.slice(i, i + 2);
      const op = ['...', '===', '!==', '**=', '<<=', '>>=', '&&=', '||=', '??='].includes(three) ? three : ['=>', '==', '!=', '<=', '>=', '&&', '||', '??', '?.', '++', '--', '+=', '-=', '*=', '/='].includes(two) ? two : c;
      i += op.length;
      push('punct', op, start);
    }
  }
  return tokens;
}

/** The tokens of a call's arguments (from its '(' to the matching ')'), and of its first argument. */
function callArgs(tokens, open) {
  let depth = 0;
  const all = [];
  const first = [];
  let inFirst = true;
  let end = tokens.length;
  for (let k = open; k < tokens.length; k++) {
    const tok = tokens[k];
    if (tok.t === 'comment') continue;
    if (tok.v === '(' || tok.v === '[' || tok.v === '{') depth++;
    else if (tok.v === ')' || tok.v === ']' || tok.v === '}') {
      depth--;
      if (depth === 0) {
        end = k;
        break;
      }
    }
    if (k === open) continue;
    if (depth === 1 && tok.v === ',') inFirst = false;
    all.push(tok);
    if (inFirst) first.push(tok);
  }
  return { all, first, end };
}

/** A plain literal: one string, or a template without ${} parts. */
const literal = (toks) => {
  const own = toks.filter((t) => !t.inTemplate);
  return own.length === 1 && (own[0].t === 'str' || (own[0].t === 'tpl' && !own[0].dynamic));
};
/** Built from pieces: a template with ${} parts, or a + concatenation involving a string. */
const built = (toks) => {
  const own = toks.filter((t) => !t.inTemplate); // tokens of the argument itself, not of code inside its templates
  // a template right after an identifier is tagged (sql`...`): the tag decides what its values become
  const untagged = own.filter((t, i) => t.t === 'tpl' && !(i > 0 && own[i - 1].t === 'id'));
  return untagged.some((t) => t.dynamic) || (own.some((t) => t.v === '+') && own.some((t) => t.t === 'str' || t.t === 'tpl'));
};

/**
 * Findings in one file's source: [{ rule, line, col, message }]. Lines marked `lootless-ignore <rule>` (on the line
 * or the one above) are skipped.
 */
export function checkSource(src) {
  const tokens = tokenize(src);
  const ignored = new Map(); // line → rules
  for (const tok of tokens) {
    if (tok.t !== 'comment') continue;
    const m = /lootless-ignore\s+([\w-]+(?:\s*,\s*[\w-]+)*)/.exec(tok.v);
    if (!m) continue;
    const rules = m[1].split(/\s*,\s*/);
    for (const l of [tok.line, tok.line + 1]) ignored.set(l, [...(ignored.get(l) ?? []), ...rules]);
  }
  const code = tokens.filter((t) => t.t !== 'comment');
  const findings = [];
  const report = (rule, tok) => {
    if (ignored.get(tok.line)?.includes(rule)) return;
    findings.push({ rule, line: tok.line, col: tok.col, message: RULES[rule] });
  };
  for (let k = 0; k < code.length; k++) {
    const tok = code[k];
    const prev = code[k - 1];
    const prev2 = code[k - 2];
    const next = code[k + 1];
    if (tok.t !== 'id') continue;
    const member = prev?.v === '.' || prev?.v === '?.';
    const owner = member ? prev2 : null;
    const callAt = next?.v === '(' ? k + 1 : next?.v === '?.' && code[k + 2]?.v === '(' ? k + 2 : -1;
    const declared = prev?.t === 'id' && ['function', 'class', 'const', 'let', 'var', 'get', 'set', 'async'].includes(prev.v);
    if (declared) continue;
    // a method definition (name(...) { ... }), not a call
    if (callAt > 0 && code[callArgs(code, callAt).end + 1]?.v === '{' && !['=>'].includes(code[callArgs(code, callAt).end + 1]?.v)) continue;

    if (tok.v === 'eval' && !member && callAt > 0) report('eval', tok);
    else if (tok.v === 'Function' && !member && (callAt > 0 || prev?.v === 'new')) report('function-constructor', tok);
    else if (owner?.v === 'vm' && /^(runIn\w*Context|runInThisContext|compileFunction|Script|SourceTextModule)$/.test(tok.v)) report('vm', tok);
    else if (/^(exec|execSync)$/.test(tok.v) && callAt > 0 && (!member || /^(child_process|cp|childProcess)$/.test(owner?.v ?? ''))) {
      if (!literal(callArgs(code, callAt).first)) report('shell-injection', tok);
    } else if (/^(spawn|spawnSync|execFile|execFileSync|fork)$/.test(tok.v) && callAt > 0) {
      const { all } = callArgs(code, callAt);
      for (let j = 0; j + 2 < all.length; j++) if (all[j].v === 'shell' && all[j + 1].v === ':' && all[j + 2].v !== 'false') report('shell-option', all[j]);
    } else if (member && QUERY_METHODS.has(tok.v) && callAt > 0) {
      if (built(callArgs(code, callAt).first)) report('sql-concat', tok);
    } else if (tok.v === 'unsafeRaw' && callAt > 0) {
      if (!literal(callArgs(code, callAt).first)) report('unsafe-raw', tok);
    } else if ((tok.v === 'import' || tok.v === 'require') && !member && callAt > 0) {
      const { first } = callArgs(code, callAt);
      if (first.length && !literal(first)) report('dynamic-load', tok);
    } else if (tok.v === 'template' && member && /^(_|lodash)$/.test(owner?.v ?? '') && callAt > 0) report('lodash-template', tok);
  }
  return findings;
}

export const rules = RULES;
