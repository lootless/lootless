// Node's own modules, kept out of reach of the code in a sandbox, and of an app's under lootless-start.
//
// An object that crosses a MessageChannel (or structuredClone) names the internal module and the class that make it on
// the other side, and Node takes that name from the object. An object of the sandbox's own could name any: the class
// behind a FileHandle with a number for its descriptor, the Worker that was sealed, the function that hands out Node's
// bindings. So the names are a list here. Node has no option for it; the function that reads the name is replaced, by
// way of the binding that sets it, which is reached by the same road once, before any code of the sandbox's runs.
const { getOwnPropertySymbols, getPrototypeOf, defineProperty, setPrototypeOf } = Object;
const NativeRangeError = RangeError;
/** The largest RSA key for a job in the pool: a private operation with one of 65536 bits takes minutes. */
const KEY_BITS = 8_192;
const { apply } = Reflect;
const own = (o) => setPrototypeOf(o, null);

const listed = (specs) => {
  const list = own({});
  for (const spec of specs) {
    const [module, name] = spec.split(':');
    list[spec] = own({ module, name });
  }
  return list;
};
const WEB = [
  'internal/blob:Blob', 'internal/file:TransferableFile', 'internal/crypto/keys:InternalCryptoKey', 'internal/abort_controller:ClonedAbortSignal',
  'internal/worker/clone_dom_exception:DOMException', 'internal/worker/clone_dom_exception:QuotaExceededError', 'internal/webstreams/transfer:InternalCloneableDOMException', 'internal/webstreams/readablestream:TransferredReadableStream',
  'internal/webstreams/writablestream:TransferredWritableStream', 'internal/webstreams/transformstream:TransferredTransformStream',
];
/**
 * What a thread takes. web: what a sandbox may clone or transfer between ports of its own, web objects, none of which
 * holds more than its data. node: all that Node itself makes this way, for an app (which may open files). none: plain
 * data only.
 */
const CLONES = own({
  none: listed([]),
  web: listed(WEB),
  node: listed([
    ...WEB, 'internal/fs/promises:FileHandle', 'internal/blocklist:InternalBlockList', 'internal/socketaddress:InternalSocketAddress', 'internal/crypto/x509:InternalX509Certificate',
    'internal/histogram:ClonedHistogram', 'internal/histogram:ClonedRecordableHistogram', 'net:Socket', 'net:Server', 'net:_TransferredBoundSocket',
  ]),
});

/** An export of an internal module, by the road that is closed below. */
function internal(spec) {
  const { MessageChannel, receiveMessageOnPort } = process.getBuiltinModule('node:worker_threads');
  const symbols = getOwnPropertySymbols(Blob.prototype);
  const clone = symbols.find((s) => s.description === 'messaging_clone_symbol');
  const deserialize = symbols.find((s) => s.description === 'messaging_deserialize_symbol');
  if (!clone || !deserialize) return undefined;
  const named = defineProperty(new Blob([]), clone, { value: () => ({ data: {}, deserializeInfo: spec }) });
  let found;
  const { port1, port2 } = new MessageChannel();
  // Node looks at the export's prototype to see whether it is a class for this
  defineProperty(Function.prototype, 'prototype', { configurable: true, get() { found ??= this; return undefined; } });
  defineProperty(Object.prototype, deserialize, { configurable: true, get() { found ??= this.constructor; return undefined; } });
  try {
    port1.postMessage(named);
    receiveMessageOnPort(port2);
  } catch {
    /* it is not one */
  } finally {
    delete Function.prototype.prototype;
    delete Object.prototype[deserialize];
    port1.close();
  }
  return found;
}

/**
 * Closes the road. clones: which of the lists above this thread takes. Returns Node's internalBinding, for what else is sealed by it. Throws when this Node works in another way:
 * the sandbox then does not start.
 */
export function sealInternals({ clones = 'web' } = {}) {
  const list = CLONES[clones];
  const binding = internal('internal/bootstrap/realm:internalBinding');
  const load = internal('internal/bootstrap/realm:require');
  if (typeof binding !== 'function' || typeof load !== 'function') throw new Error('[lootless] failed to seal Node\'s internal modules');
  const { setDeserializerCreateObjectFunction } = binding('messaging');
  setDeserializerCreateObjectFunction((spec) => {
    const known = typeof spec === 'string' ? list[spec] : undefined;
    if (known === undefined) throw Object.assign(new Error('[lootless] an object of this kind is not cloned here'), { code: 'ERR_ACCESS_DENIED' });
    const Class = load(known.module)[known.name];
    return new Class();
  });
  if (internal('internal/bootstrap/realm:internalBinding') !== undefined) throw new Error('[lootless] failed to seal Node\'s internal modules');
  return binding;
}

/**
 * async_hooks shows Node's own handles to anybody, and a handle leads to its class by its constructor. Takes that away
 * from a class that must not be used directly; Node makes its own without it.
 */
export function hideClass(binding, module, name) {
  const Class = binding(module)[name];
  if (typeof Class !== 'function' || Class.prototype?.constructor !== Class) throw new Error(`[lootless] failed to seal Node's ${name}`);
  defineProperty(Class.prototype, 'constructor', own({ value: undefined, writable: false, configurable: false, enumerable: false }));
}

/**
 * The same for an app under lootless-start, whose limits (egress, loading) stand in JavaScript in front of those
 * modules. A Node that works in another way starts the app without it, and says so.
 */
export function closeInternals() {
  try {
    // the class behind Worker starts a thread without the flags, the permission model, and the preload
    hideClass(sealInternals({ clones: 'node' }), 'worker', 'Worker');
  } catch {
    process.emitWarning('this Node release is not known to Lootless: Node\'s internal modules stay within reach of the app\'s code', { code: 'LOOTLESS_INTERNALS' });
  }
}

/**
 * One job of this thread in the pool at a time. Every job of node:crypto's and Web Crypto's is made by one of these
 * classes and enters the pool through its run(): counted there, it cannot be said to be over before it is, whatever has
 * become of Promise. To be called before Node's crypto modules load, which take the classes from the binding then.
 */
export function queueJobs(binding) {
  const crypto = binding('crypto');
  const { kCryptoJobSync, kCryptoJobAsync, KeyObjectHandle } = crypto;
  const { keyDetail } = KeyObjectHandle.prototype;
  // What the native side runs now: only a job that is over is there. An ondone called by hand, or in a scope made up
  // with AsyncResource, is not (executionAsyncResource() of node:async_hooks would be taken in by the second).
  const { async_hook_fields: fields, executionAsyncResource: running, lazyExecutionAsyncResource: lazy, constants: { kStackLength } } = binding('async_wrap');
  if (typeof running !== 'function' || !Number.isInteger(kStackLength)) throw new Error('[lootless] failed to seal the jobs of node:crypto');
  // Node 26 leaves its stack alone for a callback while nobody uses hooks, and has that callback's object elsewhere
  const isOver = (job) => running(fields[kStackLength] - 1) === job || (lazy !== undefined && lazy(fields[kStackLength]) === job);
  const { isView } = ArrayBuffer;
  const { construct, defineProperty: define, getOwnPropertyDescriptor: getOwn } = Reflect;
  const { then } = Promise.prototype;
  const NativePromise = Promise;
  const modes = new WeakMap();
  const { get, set } = WeakMap.prototype;
  let first = null; // of those that wait: { start, next }
  let last = null;
  let busy = false;
  const next = () => {
    const job = first;
    if (job === null) {
      busy = false;
      return;
    }
    first = job.next;
    if (first === null) last = null;
    job.start();
  };
  const enter = (start) => {
    if (!busy) {
      busy = true;
      return start();
    }
    const job = own({ start, next: null });
    if (last === null) first = job;
    else last.next = job;
    last = job;
  };
  let sealed = 0;
  for (const name of Object.keys(crypto)) {
    const Job = crypto[name];
    const run = typeof Job === 'function' && Job.prototype ? Object.getOwnPropertyDescriptor(Job.prototype, 'run')?.value : undefined;
    if (typeof run !== 'function') continue;
    sealed++;
    define(crypto, name, own({
      value: function (...args) {
        const mode = args[0];
        // whatever road the key came by; a job done at once is on the cell's own time
        for (let i = 1; mode !== kCryptoJobSync && i < args.length; i++) {
          if (args[i] === null || typeof args[i] !== 'object' || isView(args[i])) continue;
          let bits;
          try {
            bits = apply(keyDetail, args[i], [own({})])?.modulusLength;
          } catch {
            continue; // no key
          }
          if (bits > KEY_BITS) throw new NativeRangeError(`a key of ${bits} bits is more than a lootless cell may use`);
        }
        const job = construct(Job, args);
        // its own: assigned to, it would otherwise reach a setter on Object.prototype, with the job for its this
        define(job, 'ondone', own({ value: undefined, writable: true, configurable: true, enumerable: true }));
        apply(set, modes, [job, mode]);
        return job;
      },
      writable: true, configurable: true, enumerable: true,
    }));
    // async_hooks shows a job to anybody, and it would lead to its class
    define(Job.prototype, 'constructor', own({ value: undefined, writable: false, configurable: false, enumerable: false }));
    define(Job.prototype, 'run', own({
      value: function () {
        const job = this;
        const mode = apply(get, modes, [job]);
        if (mode === undefined) throw Object.assign(new Error('this job is denied inside a lootless cell'), { code: 'ERR_ACCESS_DENIED' });
        if (mode === kCryptoJobSync) return apply(run, job, []);
        apply(set, modes, [job, undefined]); // once
        if (mode === kCryptoJobAsync) {
          const done = getOwn(job, 'ondone').value;
          let over = false;
          define(job, 'ondone', own({
            value: function (...args) {
              if (!over && isOver(job)) {
                over = true;
                next();
              }
              return apply(done, this, args);
            },
            writable: false, configurable: false, enumerable: true,
          }));
          enter(() => { apply(run, job, []); });
          return undefined;
        }
        // for Web Crypto it answers with a promise: Node's own, when nothing is before it
        const begin = () => {
          let mine;
          try {
            mine = apply(run, job, []);
          } catch (e) {
            next();
            throw e;
          }
          // for this one call: its constructor is what then() asks for the class of the next promise
          define(mine, 'constructor', own({ value: undefined, writable: true, configurable: true, enumerable: false }));
          apply(then, mine, [next, next]);
          delete mine.constructor;
          return mine;
        };
        if (!busy) return enter(begin);
        return new NativePromise((resolve, reject) => {
          enter(() => {
            try {
              apply(then, begin(), [resolve, reject]);
            } catch (e) {
              reject(e);
            }
          });
        });
      },
      writable: false, configurable: false, enumerable: false,
    }));
  }
  if (sealed === 0) throw new Error('[lootless] failed to seal the jobs of node:crypto');
}

/**
 * Node ends the process, and with it every cell of the shard, when a scope of async_hooks is left with another id than
 * it was entered with, and an object without a proper id is enough for that. A thread can do without the check (Node
 * has --no-force-async-hooks-checks for it), which comes back each time a hook is enabled.
 */
export function forgiveScopes(binding, hooks) {
  const { async_hook_fields: fields, constants } = binding('async_wrap');
  const { kCheck } = constants;
  if (!Number.isInteger(kCheck) || typeof fields?.[kCheck] !== 'number') throw new Error('[lootless] failed to seal node:async_hooks');
  const { defineProperty: define, getOwnPropertyDescriptor: getOwn } = Reflect;
  const { isProxy } = process.getBuiltinModule('node:util').types;
  const sample = hooks.createHook({});
  const keys = getOwnPropertySymbols(sample);
  const proto = getPrototypeOf(sample);
  const names = ['enable', 'disable'];
  for (let n = 0; n < names.length; n++) {
    const original = proto[names[n]];
    define(proto, names[n], own({
      value: function () {
        // plain values from here on: nothing of the cell's runs between the check's coming back and its going
        let plain = this !== null && typeof this === 'object' && !isProxy(this);
        for (let i = 0; plain && i < keys.length; i++) {
          const d = getOwn(this, keys[i]);
          plain = d !== undefined && d.get === undefined && d.set === undefined
            && define(this, keys[i], own({ value: d.value, writable: false, configurable: false }));
        }
        if (!plain) throw Object.assign(new Error('this is no hook of node:async_hooks'), { code: 'ERR_ACCESS_DENIED' });
        try {
          return apply(original, this, []);
        } finally {
          fields[kCheck] = 0;
        }
      },
      writable: false, configurable: false, enumerable: false,
    }));
  }
  fields[kCheck] = 0;
}

/**
 * The streams of node:zlib do their work on this thread: a write is one job in the pool otherwise, as long as its chunk
 * is large (minutes, for brotli), and four of them keep the pool.
 */
export function compressHere(binding, later = setImmediate) {
  const zlib = binding('zlib');
  const { defineProperty: define, getOwnPropertyDescriptor } = Reflect;
  const callbacks = new WeakMap();
  const { get, set } = WeakMap.prototype;
  let sealed = 0;
  for (const name of Object.keys(zlib)) {
    const proto = typeof zlib[name] === 'function' ? zlib[name].prototype : undefined;
    // shared by the classes of one kind: found where it is
    const { init, write, writeSync } = proto ?? {};
    if (typeof init !== 'function' || typeof write !== 'function' || typeof writeSync !== 'function') continue;
    sealed++;
    const lock = (key, value) => define(proto, key, own({ value, writable: false, configurable: false, enumerable: false }));
    lock('init', function (...args) {
      for (let i = 0; i < args.length; i++) if (typeof args[i] === 'function') apply(set, callbacks, [this, args[i]]);
      return apply(init, this, args);
    });
    lock('write', function (...args) {
      const handle = this;
      let failed = false;
      const before = getOwnPropertyDescriptor(handle, 'onerror');
      const onerror = before?.value;
      define(handle, 'onerror', own({ value: function (...error) { failed = true; return apply(onerror, this, error); }, writable: true, configurable: true, enumerable: true }));
      try {
        apply(writeSync, handle, args);
      } finally {
        define(handle, 'onerror', own({ value: onerror, writable: true, configurable: true, enumerable: true }));
      }
      if (!failed) later(() => apply(apply(get, callbacks, [handle]), handle, []));
    });
    lock('constructor', undefined);
  }
  if (sealed === 0) throw new Error('[lootless] failed to seal the streams of node:zlib');
}
