// child_process.fork under lootless-start: a process the app forks runs the app's code, so it starts as the app did.
//
// fork() hands the child this process's options (process.execArgv) and environment unless the caller gives its own,
// which is an ordinary thing to do: { env: { PORT } } or { execArgv: [] } started a process without the policy, the
// preload, or V8's refusal of code from strings, and said nothing. Here the options lootless-start gave come first,
// whatever the caller passes, and its values go back into the environment, as for a worker (src/worker-guard.js). An
// option of the caller's is passed on when it only tunes the process; anything else (--import, --require, --eval) could
// load code before the first guard and is refused. node:cluster forks through this function too.
//
// spawn and exec start any program: what allow.childProcess grants, and under none of these limits (docs/LOCKDOWN.md).
import {
  ArrayIsArray,
  ArrayPrototypeIncludes,
  ErrorCaptureStackTrace,
  FileURLToPath,
  ObjectDefineProperty,
  ObjectSetPrototypeOf,
  ReflectApply,
  RegExpPrototypeExec,
  SafeTextDecoder,
  TextDecoderPrototypeDecode,
} from './primordials-core.js';
import { append, hrefOf, launchEnvironment } from './worker-guard.js';
import { withHint, SEE } from './hints.js';

const URLCtor = URL;
const isView = ArrayBuffer.isView;
// what lootless-start gave, which ends with its own --import: in a worker, the list may have grown since
const LAST = [`--import=${new URLCtor('./preload.js', import.meta.url).href}`, `--import=${new URLCtor('./codegen-refusal.js', import.meta.url).href}`];
const LAUNCH_ARGS = [];
for (let i = 0; i < process.execArgv.length; i++) {
  LAUNCH_ARGS[i] = process.execArgv[i];
  if (ArrayPrototypeIncludes(LAST, LAUNCH_ARGS[i])) break;
}
// what Node's fork takes (and node:cluster passes); anything else a caller adds says nothing to it
const OPTIONS = ['cwd', 'detached', 'env', 'execPath', 'execArgv', 'gid', 'uid', 'serialization', 'signal', 'killSignal', 'silent', 'stdio', 'timeout', 'argv0', 'windowsHide', 'windowsVerbatimArguments'];
// memory, stack, warnings, and what node:cluster adds itself: nothing that names code or a file
const TUNING = /^--(?:max[-_]old[-_]space[-_]size(?:[-_]percentage)?|max[-_]semi[-_]space[-_]size|stack[-_]size|stack-trace-limit|max-http-header-size|dns-result-order|unhandled-rejections|inspect-port|title)=[^\0]*$|^--(?:no-warnings|no-deprecation|trace-warnings|trace-deprecation|trace-uncaught|enable-source-maps|expose[-_]gc|preserve-symlinks)$/;

const refused = (what, fix, fn) => {
  const e = new Error(withHint(`[lootless] lootless-start: ${what} is refused`, fix, SEE.policy));
  ErrorCaptureStackTrace(e, fn);
  return ObjectDefineProperty(e, 'code', { value: 'ERR_LOOTLESS_LOCKDOWN', writable: true, enumerable: false, configurable: true });
};

let installed = false;
/** From the app's first line, when it may start processes at all. */
export function guardFork() {
  if (installed) return;
  installed = true;
  const childProcess = process.getBuiltinModule('node:child_process');
  const original = childProcess.fork;
  const fork_ = {
    fork(modulePath, args, options) {
      // the argument forms Node takes: (file), (file, args), (file, options), (file, args, options)
      let list = args;
      let given = options;
      if (args !== null && typeof args === 'object' && !ArrayIsArray(args)) {
        given = args;
        list = [];
      }
      if (given !== undefined && given !== null && (typeof given !== 'object' || ArrayIsArray(given))) return ReflectApply(original, childProcess, [modulePath, list, given]); // Node's own error
      // it goes on the command line where the file is: "-e" there makes the next argument code
      let file = modulePath;
      if (modulePath instanceof URLCtor) file = FileURLToPath(hrefOf(modulePath)); // the path Node would make of it
      else if (isView(modulePath)) file = TextDecoderPrototypeDecode(new SafeTextDecoder(), modulePath);
      else if (typeof modulePath !== 'string') throw ObjectDefineProperty(new TypeError('The "modulePath" argument must be of type string or an instance of Buffer or URL'), 'code', { value: 'ERR_INVALID_ARG_TYPE', writable: true, enumerable: true, configurable: true });
      if (typeof file === 'string' && file[0] === '-') throw refused('forking an option in place of a file', "pass the file's path: ./worker.js", fork_);
      const copy = ObjectSetPrototypeOf({ ...given }, null); // each option read once, and none from Object.prototype
      const opts = ObjectSetPrototypeOf({}, null);
      for (let i = 0; i < OPTIONS.length; i++) if (copy[OPTIONS[i]] !== undefined) opts[OPTIONS[i]] = copy[OPTIONS[i]];
      const execArgv = [];
      for (let i = 0; i < LAUNCH_ARGS.length; i++) append(execArgv, LAUNCH_ARGS[i]);
      if (opts.execArgv) {
        if (!ArrayIsArray(opts.execArgv)) throw refused('fork with execArgv that is not an array', "execArgv: ['--max-old-space-size=512']", fork_);
        for (let i = 0; i < opts.execArgv.length; i++) {
          const a = opts.execArgv[i]; // read once
          if (ArrayPrototypeIncludes(LAUNCH_ARGS, a)) continue;
          if (typeof a !== 'string' || !RegExpPrototypeExec(TUNING, a)) throw refused(`fork with the option ${JSON.stringify(String(a)).slice(0, 100)}`, 'a forked process gets the options of this one; memory limits and the like are passed on (--max-old-space-size=512), written with =. What a loader needs goes in NODE_OPTIONS before lootless-start', fork_);
          append(execArgv, a);
        }
      }
      opts.execArgv = execArgv;
      const env = ObjectSetPrototypeOf({}, null);
      const source = opts.env || process.env;
      for (const k in source) env[k] = source[k]; // as Node reads it: inherited names too
      opts.env = launchEnvironment(env);
      return ReflectApply(original, childProcess, [file, list, opts]);
    },
  }.fork;
  ObjectDefineProperty(childProcess, 'fork', { value: fork_, writable: true, enumerable: true, configurable: true });
  process.getBuiltinModule('node:module').syncBuiltinESMExports();
}
