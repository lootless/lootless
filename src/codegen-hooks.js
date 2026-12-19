// Code generation for named packages only (allow.codeGeneration in lootless.policy.json), under V8's flag.
//
// lootless-start keeps --disallow-code-generation-from-strings for the whole process and preloads this module when
// the policy names packages. It makes one realm (a vm context) whose Function may turn strings into code, and, as each
// module of a named package loads, gives that module the realm's Function in place of the global one. Every other
// module keeps the global Function, which V8 refuses.
//
// What runs in the realm sees the realm's globals, not Node's: no process, no require, no Buffer. A template injection
// in an allowed engine (`<%= this.constructor.constructor('return process')() %>`) reaches only objects passed in from
// the main context, whose Function V8 refuses. It is not a sandbox (code there can call what it is given), but a
// string turned into code there does not become a foothold in the process.
//
// How a module gets the realm's Function: its source is rewritten as it loads, with one statement on its first line
// (so line numbers do not move): `const Function = take("<token>")`. Tokens are random, issued per module, used once,
// and exist only in the rewritten source in memory: importing this module and calling take() without one gets
// nothing. Only the identifier Function is replaced: a package that takes it from globalThis (lodash's _.template)
// or uses eval still meets V8's refusal.
//
// Objects made by generated code belong to the realm: better-sqlite3's rows are plain objects whose prototype is the
// realm's Object.prototype (row instanceof Object is false; JSON, spread, and property access are unchanged).
import module from 'node:module';
import vm from 'node:vm';
import { randomBytes } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadPolicy } from './policy.js';

const SELF = import.meta.url;
const tokens = new Map(); // token → package, until used
let realmFunction = null;

/** The realm's Function, for the module whose rewritten source holds this token; once. */
export function take(token) {
  if (typeof token !== 'string' || !tokens.has(token)) throw new EvalError('[lootless] code generation: not a module of a package in allow.codeGeneration');
  tokens.delete(token);
  return realmFunction;
}

/** The package a file belongs to (the folder after its last node_modules), or null. */
function packageOf(url) {
  if (typeof url !== 'string' || !url.startsWith('file:')) return null;
  const parts = fileURLToPath(url).split(path.sep);
  const at = parts.lastIndexOf('node_modules');
  if (at === -1 || !parts[at + 1]) return null;
  return parts[at + 1].startsWith('@') ? `${parts[at + 1]}/${parts[at + 2]}` : parts[at + 1];
}

/** Where a statement can go on the first line: after a hashbang and, for CommonJS, after the directive prologue. */
function insertAt(src, commonjs) {
  let at = 0;
  if (src.startsWith('#!')) {
    const nl = src.indexOf('\n');
    at = nl === -1 ? src.length : nl + 1;
  }
  if (commonjs) {
    // 'use strict' must stay the first statement of the module, or the module stops being strict
    const re = /\s*(?:\/\/[^\n]*\n|\/\*[\s\S]*?\*\/|(['"])use strict\1\s*;?)/y;
    re.lastIndex = at;
    let m;
    let end = at;
    while ((m = re.exec(src))) {
      end = re.lastIndex;
      if (m[1]) break;
    }
    if (/(['"])use strict\1/.test(src.slice(at, end))) at = end;
  }
  return at;
}

function install(packages) {
  const realm = vm.createContext({}, { codeGeneration: { strings: true, wasm: false } });
  // nothing can be added to the realm's built-in prototypes either
  // lootless-ignore vm: a fixed statement, run once at startup in the realm this module makes
  vm.runInContext(
    'for (const C of [Object, Function, Array, String, Number, Boolean, Symbol, BigInt, Date, RegExp, Error, Promise, Map, Set, WeakMap, WeakSet]) Object.preventExtensions(C.prototype);',
    realm,
  );
  // lootless-ignore vm: reads the realm's Function; no input
  realmFunction = vm.runInContext('Function', realm);
  module.registerHooks({
    load(url, context, next) {
      const r = next(url, context);
      const pkg = packageOf(url);
      if (!pkg || !packages.has(pkg) || r.source == null) return r;
      const format = r.format ?? context.format;
      // a file require() loads may come without a format: CommonJS, unless it is .mjs
      const commonjs = format === 'commonjs' || (format == null && !url.endsWith('.mjs'));
      if (!commonjs && format !== 'module') return r;
      const src = typeof r.source === 'string' ? r.source : Buffer.from(r.source).toString('utf8');
      const token = randomBytes(24).toString('base64url');
      tokens.set(token, pkg);
      const stmt = commonjs ? `const Function = require(${JSON.stringify(fileURLToPath(SELF))}).take(${JSON.stringify(token)});` : `import { take as __lootlessTake } from ${JSON.stringify(SELF)}; const Function = __lootlessTake(${JSON.stringify(token)});`;
      const at = insertAt(src, commonjs);
      return { ...r, source: `${src.slice(0, at)}${stmt}${src.slice(at)}` };
    },
  });
}

// Installed only when lootless-start preloads this module (it sets the marker, which is removed here): imported later,
// by the app or by an import() of input, it installs nothing
const preloaded = process.env.LOOTLESS_CODEGEN_PRELOAD === '1';
delete process.env.LOOTLESS_CODEGEN_PRELOAD;
if (preloaded && !realmFunction && process.env.LOOTLESS_POLICY) {
  const packages = new Set(loadPolicy(process.env.LOOTLESS_POLICY).codeGeneration.map((c) => c.package));
  if (packages.size) install(packages);
}
