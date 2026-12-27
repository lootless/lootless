// v8.setFlagsFromString under lootless-start. Some of V8's flags name a file, and V8 writes it itself, past Node's
// permission model (--redirect-code-traces-to, --trace-turbo-path, --logfile, ...). Which ones do changes with V8, so
// this is a list of what may be set while the app runs, and the rest is refused. A flag the app needs goes on the
// command line or in NODE_OPTIONS, where whoever starts the app sets it. The same goes for a heap snapshot that V8 is to
// write once memory runs out: Node before 24 does not ask the permission model about it (v8.writeHeapSnapshot does).
import { ObjectDefineProperty, ReflectApply, RegExpPrototypeExec } from './primordials-core.js';
import { withHint, SEE } from './hints.js';

// one flag, whole: V8 reads several from one string
const HARMLESS = /^--(?:(?:no[-_]?)?expose[-_]gc|max[-_]old[-_]space[-_]size=\d{1,9}|max[-_]semi[-_]space[-_]size=\d{1,9})$/;

// asked for as a whole: where the snapshot goes is set elsewhere (--diagnostic-dir)
const has = process.permission?.has;
const permitted = (scope) => ReflectApply(has, process.permission, [scope]);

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
  const nearLimit = v8.setHeapSnapshotNearHeapLimit;
  const setHeapSnapshotNearHeapLimit = {
    setHeapSnapshotNearHeapLimit(limit) {
      if (process.permission !== undefined && !permitted('fs.write')) {
        throw ObjectDefineProperty(new Error(withHint('[lootless] lootless-start: v8.setHeapSnapshotNearHeapLimit is refused: Node writes the snapshot whatever folders the app may write', 'v8.writeHeapSnapshot(path), with a path in a folder of allow.write; or --heapsnapshot-near-heap-limit where the app is started', SEE.inProcess)), 'code', { value: 'ERR_LOOTLESS_LOCKDOWN', writable: true, enumerable: false, configurable: true });
      }
      return ReflectApply(nearLimit, v8, [limit]);
    },
  }.setHeapSnapshotNearHeapLimit;
  ObjectDefineProperty(v8, 'setHeapSnapshotNearHeapLimit', { value: setHeapSnapshotNearHeapLimit, writable: true, enumerable: true, configurable: true });
  process.getBuiltinModule('node:module').syncBuiltinESMExports();
}
