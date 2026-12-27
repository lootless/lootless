// v8.setFlagsFromString under lootless-start. Some of V8's flags name a file, and V8 writes it itself, past Node's
// permission model (--redirect-code-traces-to, --trace-turbo-path, --logfile, ...). Which ones do changes with V8, so
// this is a list of what may be set while the app runs, and the rest is refused. A flag the app needs goes on the
// command line or in NODE_OPTIONS, where whoever starts the app sets it.
import { ObjectDefineProperty, ReflectApply, RegExpPrototypeExec } from './primordials-core.js';
import { withHint, SEE } from './hints.js';

// one flag, whole: V8 reads several from one string
const HARMLESS = /^--(?:(?:no[-_]?)?expose[-_]gc|max[-_]old[-_]space[-_]size=\d{1,9}|max[-_]semi[-_]space[-_]size=\d{1,9})$/;

let installed = false;
/** From the app's first line, in every thread and forked process. */
export function guardV8Flags() {
  if (installed) return;
  installed = true;
  const v8 = process.getBuiltinModule('node:v8');
  const original = v8.setFlagsFromString;
  const setFlagsFromString = {
    setFlagsFromString(flags) {
      // what is not a string is Node's to refuse
      if (typeof flags === 'string' && RegExpPrototypeExec(HARMLESS, flags) === null) {
        throw ObjectDefineProperty(new Error(withHint('[lootless] lootless-start: v8.setFlagsFromString is refused: some of V8\'s flags name files to write', 'set the flag where the app is started (NODE_OPTIONS, or on the command line)', SEE.inProcess)), 'code', { value: 'ERR_LOOTLESS_LOCKDOWN', writable: true, enumerable: false, configurable: true });
      }
      return ReflectApply(original, v8, [flags]);
    },
  }.setFlagsFromString;
  ObjectDefineProperty(v8, 'setFlagsFromString', { value: setFlagsFromString, writable: true, enumerable: true, configurable: true });
  process.getBuiltinModule('node:module').syncBuiltinESMExports();
}
