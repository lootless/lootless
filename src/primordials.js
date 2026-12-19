// Built-in methods as they were when Lootless loaded, called without looking them up again: the module hooks and the
// stack-trace guard run inside other code's calls, and a built-in prototype changed after startup (by a bug, or by
// code that reached the main realm's objects) must not change what they do. Node's own modules work the same way.
//
// uncurry(String.prototype.slice)(s, 1) is s.slice(1) with the method taken now; a method looked up on the object
// at call time (s.slice) or spread arguments (f(...args), which runs the array iterator) would not be.
import { hash as cryptoHash, randomBytes as cryptoRandomBytes } from 'node:crypto';
import fs from 'node:fs';
import { fileURLToPath as urlFileURLToPath } from 'node:url';

const { apply: ReflectApply, defineProperty: ReflectDefineProperty, getOwnPropertyDescriptor: ReflectGetOwnPropertyDescriptor, ownKeys: ReflectOwnKeys } = Reflect;
const uncurry = Function.prototype.bind.bind(Function.prototype.call);

export { ReflectApply, ReflectDefineProperty, ReflectGetOwnPropertyDescriptor, ReflectOwnKeys };
export const ObjectDefineProperty = Object.defineProperty;
export const ObjectFreeze = Object.freeze;
export const ObjectGetPrototypeOf = Object.getPrototypeOf;
export const ObjectGetOwnPropertyNames = Object.getOwnPropertyNames;
export const JSONStringify = JSON.stringify;
export const JSONParse = JSON.parse;
export const SymbolFor = Symbol.for;
export const ErrorCaptureStackTrace = Error.captureStackTrace;
export const MainError = Error;
export const ReflectDeleteProperty = Reflect.deleteProperty;

// Node's own functions, as they were when Lootless loaded: a module's exports can be replaced at run time (and
// module.syncBuiltinESMExports() pushes the replacement into named imports), so what the checks call is taken now
export const CryptoHash = cryptoHash;
export const CryptoRandomBytes = cryptoRandomBytes;
export const FsRealpathSync = fs.realpathSync;
export const FsRealpathSyncNative = fs.realpathSync.native;
export const FsReadFileSync = fs.readFileSync;
export const FsWriteSync = fs.writeSync;
export const FileURLToPath = urlFileURLToPath;

export const StringPrototypeCharCodeAt = uncurry(String.prototype.charCodeAt);
export const StringPrototypeEndsWith = uncurry(String.prototype.endsWith);
export const StringPrototypeIncludes = uncurry(String.prototype.includes);
export const StringPrototypeIndexOf = uncurry(String.prototype.indexOf);
export const StringPrototypeReplaceAll = uncurry(String.prototype.replaceAll);
export const StringPrototypeSlice = uncurry(String.prototype.slice);
export const StringPrototypeSplit = uncurry(String.prototype.split);
export const StringPrototypeStartsWith = uncurry(String.prototype.startsWith);
export const RegExpPrototypeExec = uncurry(RegExp.prototype.exec);
export const ArrayPrototypeJoin = uncurry(Array.prototype.join);
export const MapPrototypeGet = uncurry(Map.prototype.get);
export const MapPrototypeSet = uncurry(Map.prototype.set);
export const MapPrototypeHas = uncurry(Map.prototype.has);
export const MapPrototypeDelete = uncurry(Map.prototype.delete);
export const SetPrototypeHas = uncurry(Set.prototype.has);
export const SetPrototypeAdd = uncurry(Set.prototype.add);
export const WeakMapPrototypeGet = uncurry(WeakMap.prototype.get);
export const WeakMapPrototypeSet = uncurry(WeakMap.prototype.set);
export const WeakMapPrototypeHas = uncurry(WeakMap.prototype.has);
export const BufferPrototypeToString = uncurry(Buffer.prototype.toString);
export const TextDecoderPrototypeDecode = uncurry(TextDecoder.prototype.decode);
export const SafeMap = Map;
export const SafeSet = Set;
export const SafeWeakMap = WeakMap;
export const SafeTextDecoder = TextDecoder;

/** A new array of at(0) ... at(length - 1), filled without the array's setters or iterator. */
export function arrayOf(length, at) {
  const out = [];
  for (let i = 0; i < length; i++) ReflectDefineProperty(out, i, { value: at(i), writable: true, enumerable: true, configurable: true });
  return out;
}
