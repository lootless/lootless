// What the cells of a shard share because they are one process, closed or bounded in each cell (seal.js calls this):
//
// - The descriptor table. A descriptor is a number, and any cell could use the number of another's: read where it stands
//   in a file (a way out for a payload in someone else's cell), close it, or take what is on the shard's pipe. So a cell
//   has no function that takes or gives a descriptor. Files are read by path, whole.
// - The thread pool: four threads for every cell. One pbkdf2() with 2^31 iterations keeps one for minutes, also after its
//   cell is gone. node:crypto's calls with a callback, and all of node:zlib, do their work on the cell's own thread instead,
//   where the request's time limit ends it; Web Crypto runs one job of a cell at a time (seal-internals.js), of bounded
//   size.
//
// Handler code may have changed the built-ins these functions use later, and some of what follows runs only when a module
// is first asked for. So the built-ins are taken here, before it loads; no list is walked by its iterator, and no
// descriptor has a prototype.
const { apply, getOwnPropertyDescriptor, ownKeys, defineProperty: Reflect_defineProperty } = Reflect;
const { setPrototypeOf, getPrototypeOf, assign } = Object;
const NativeError = Error;
const NativeTypeError = TypeError;
const NativeRangeError = RangeError;
const NativeDOMException = DOMException;
const stringSlice = String.prototype.slice;
const stringIncludes = String.prototype.includes;
const { ceil, max } = Math;
const later = setImmediate;
const { isEncoding, allocUnsafeSlow } = Buffer;
const bufferToString = Buffer.prototype.toString;
const bufferSubarray = Buffer.prototype.subarray;
const bufferCopy = Buffer.prototype.copy;
const own = (o) => setPrototypeOf(o, null);
const defineProperty = (o, name, descriptor) => {
  if (!Reflect_defineProperty(o, name, own(descriptor))) throw new NativeError('[lootless] failed to seal a property');
};
const startsWith = (s, start) => typeof s === 'string' && apply(stringSlice, s, [0, start.length]) === start;

function refusal(name, why = '') {
  return assign(new NativeError(`${name} is denied inside a lootless cell${why}`), { code: 'ERR_ACCESS_DENIED' });
}
const denied = (name, why) => function () { throw refusal(name, why); };
// not locked: a library that wraps one of these (graceful-fs) gets the refusal it wrapped
const put = (o, name, value) => {
  if (name in o) defineProperty(o, name, { value, writable: true, configurable: true, enumerable: getOwnPropertyDescriptor(o, name)?.enumerable ?? true });
};

const DESCRIPTOR = [
  'open', 'openSync', 'close', 'closeSync', 'read', 'readSync', 'readv', 'readvSync', 'write', 'writeSync', 'writev', 'writevSync',
  'fstat', 'fstatSync', 'fsync', 'fsyncSync', 'fdatasync', 'fdatasyncSync', 'ftruncate', 'ftruncateSync', 'futimes', 'futimesSync',
  'fchmod', 'fchmodSync', 'fchown', 'fchownSync', 'mkstemp', 'mkstempSync',
  'createReadStream', 'createWriteStream', 'ReadStream', 'WriteStream', 'FileReadStream', 'FileWriteStream', 'Utf8Stream',
  // these take a descriptor in place of a path; a cell may write nowhere anyway
  'writeFile', 'writeFileSync', 'appendFile', 'appendFileSync', 'truncate', 'truncateSync', 'lchmod', 'lchmodSync',
  // a Blob on a file: Node reads it through a FileHandle, which async_hooks shows
  'openAsBlob', 'openAsBlobSync',
];

/** Returns readFileSync as the cell has it. */
function sealFiles(fs, promises) {
  const { openSync, fstatSync, readSync, closeSync, readFileSync } = fs;
  const why = ': descriptors are shared with other cells. Read files by path (readFile)';

  function readWhole(path, flag) {
    const fd = openSync(path, flag);
    try {
      let buffer = allocUnsafeSlow(fstatSync(fd).size + 1);
      let have = 0;
      for (;;) {
        const n = readSync(fd, buffer, have, buffer.length - have, null);
        if (n === 0) return apply(bufferSubarray, buffer, [0, have]);
        have += n;
        if (have < buffer.length) continue;
        const larger = allocUnsafeSlow(max(2 * have, 8192));
        apply(bufferCopy, buffer, [larger, 0, 0, have]);
        buffer = larger;
      }
    } finally {
      closeSync(fd);
    }
  }

  const read = (path, options) => {
    if (typeof path === 'number') throw refusal('a file descriptor', why);
    let encoding = null;
    let flag = 'r';
    if (typeof options === 'string') encoding = options;
    else if (options !== null && typeof options === 'object') {
      if (options.buffer !== undefined) throw refusal('readFile({ buffer })');
      encoding = options.encoding ?? null;
      flag = options.flag ?? 'r';
    }
    // UTF-8 is read in one step inside Node, and what is wrong with the arguments is Node's to say
    if (encoding !== null && (encoding === 'utf8' || encoding === 'utf-8' || !isEncoding(encoding))) return readFileSync(path, own({ encoding, flag }));
    const buffer = readWhole(path, flag);
    return encoding === null || encoding === 'buffer' ? buffer : apply(bufferToString, buffer, [encoding]);
  };

  for (let i = 0; i < DESCRIPTOR.length; i++) {
    const name = DESCRIPTOR[i];
    put(fs, name, denied(`fs.${name}`, why));
    put(promises, name, denied(`fs.promises.${name}`, why));
  }
  put(promises, 'open', denied('fs.promises.open', why));
  put(fs, 'readFileSync', function (path, options) { return read(path, options); });
  const { accessSync } = fs;
  const aborted = (signal) => assign(new NativeError('The operation was aborted', { cause: signal.reason }), { name: 'AbortError', code: 'ABORT_ERR' });
  // what Node says at once about the arguments, and not to the callback
  const validate = (path, options) => {
    if (typeof path === 'number') throw refusal('a file descriptor', why);
    if (typeof path !== 'string' || apply(stringIncludes, path, ['\0'])) {
      try {
        accessSync(path);
      } catch (e) {
        if (startsWith(e?.code, 'ERR_INVALID_')) throw e;
      }
    }
    const encoding = typeof options === 'string' ? options : options?.encoding;
    if (encoding !== undefined && encoding !== null && encoding !== 'buffer' && !isEncoding(encoding)) throw assign(new NativeTypeError(`The argument 'encoding' is invalid encoding. Received ${typeof encoding === 'string' ? `'${encoding}'` : typeof encoding}`), { code: 'ERR_INVALID_ARG_VALUE' });
  };
  put(fs, 'readFile', function (path, options, callback) {
    const done = typeof options === 'function' ? options : callback;
    if (typeof done !== 'function') throw assign(new NativeTypeError('The "cb" argument must be of type function'), { code: 'ERR_INVALID_ARG_TYPE' });
    const given = typeof options === 'function' ? undefined : options;
    validate(path, given);
    later(() => {
      let data;
      try {
        if (given?.signal?.aborted) throw aborted(given.signal);
        data = read(path, given);
      } catch (e) {
        return done(e);
      }
      done(null, data);
    });
  });
  put(promises, 'readFile', async function (path, options) {
    if (options?.signal?.aborted) throw aborted(options.signal);
    return read(path, options);
  });
  return read;
}

/** Socket handles of Node's own open a descriptor by its number. Their prototypes are reached before anyone holds one. */
function sealHandles(net, dgram, hooks) {
  const found = own({ TCP: null, PIPE: null, UDP: null });
  const hook = hooks.createHook({
    init(id, type, trigger, resource) {
      if (type === 'TCPSERVERWRAP') found.TCP = resource;
      else if (type === 'PIPESERVERWRAP') found.PIPE = resource;
      else if (type === 'UDPWRAP') found.UDP = resource;
    },
  }).enable();
  // addresses that are none: the handles are made, and nothing is bound
  const attempt = (f) => { try { f(); } catch { /* refused after it was made; checked below */ } };
  attempt(() => net._createServerHandle('not an address', 0, 4));
  attempt(() => net._createServerHandle('/lootless/no/such/folder/socket', -1, -1));
  attempt(() => dgram.createSocket('udp4').close());
  hook.disable();
  const kinds = ['TCP', 'PIPE', 'UDP'];
  for (let i = 0; i < kinds.length; i++) {
    const kind = kinds[i];
    const proto = found[kind] && getPrototypeOf(found[kind]);
    if (!proto || typeof proto.open !== 'function') throw new NativeError(`[lootless] failed to seal ${kind} handles`);
    defineProperty(proto, 'open', { value: denied('opening a descriptor'), writable: false, configurable: false });
  }
}

/** Calls with a callback whose work Node gives to the thread pool; those without a ...Sync form do it at once when no callback is given. */
const CRYPTO = [
  'pbkdf2', 'scrypt', 'argon2', 'hkdf', 'generateKeyPair', 'generateKey', 'generatePrime', 'checkPrime', 'randomFill',
  'randomBytes', 'pseudoRandomBytes', 'prng', 'rng', 'sign', 'verify', 'diffieHellman', 'encapsulate', 'decapsulate',
];
const ZLIB = ['gzip', 'gunzip', 'deflate', 'deflateRaw', 'inflate', 'inflateRaw', 'unzip', 'brotliCompress', 'brotliDecompress', 'zstdCompress', 'zstdDecompress'];

function onOwnThread(mod, names) {
  for (let n = 0; n < names.length; n++) {
    const name = names[n];
    const original = mod[name];
    if (typeof original !== 'function') continue;
    const separate = mod[`${name}Sync`];
    const work = separate ?? original;
    const pair = name === 'generateKeyPair';
    const replacement = function (...args) {
      const callback = args.length > 0 ? args[args.length - 1] : undefined;
      if (typeof callback !== 'function') return apply(original, this, args); // at once, or Node's error for a missing callback
      args.length--;
      let error = null;
      let value;
      try {
        value = apply(work, mod, args);
      } catch (e) {
        if (startsWith(e?.code, 'ERR_INVALID_') || startsWith(e?.code, 'ERR_OUT_OF_RANGE') || startsWith(e?.code, 'ERR_MISSING_') || startsWith(e?.code, 'ERR_LOOTLESS_')) throw e; // wrong arguments: thrown by the original too
        error = e;
      }
      later(() => {
        if (error) callback(error);
        else if (pair) callback(null, value.publicKey, value.privateKey);
        else callback(null, value);
      });
      return undefined;
    };
    // what util.promisify looks for
    const keys = ownKeys(original);
    for (let i = 0; i < keys.length; i++) if (typeof keys[i] === 'symbol') defineProperty(replacement, keys[i], getOwnPropertyDescriptor(original, keys[i]));
    defineProperty(replacement, 'name', { value: name, configurable: true });
    put(mod, name, replacement);
  }
}

/** Memory these take is not in the figures of the cell's own (the shard's watch over the process is behind this). */
function boundMemory(crypto, bytes) {
  const tooMuch = (what) => assign(new NativeRangeError(`${what} inside a lootless cell`), { code: 'ERR_LOOTLESS_TOO_LARGE' });
  const scryptSync = crypto.scryptSync;
  const SCRYPT_MAXMEM = 32 * 1024 * 1024; // Node's default
  put(crypto, 'scryptSync', function (password, salt, keylen, options) {
    if (options === undefined || options === null || typeof options !== 'object') return scryptSync(password, salt, keylen, options);
    const copy = own({ ...options }); // each read once
    copy.maxmem ??= SCRYPT_MAXMEM;
    if (copy.maxmem > bytes) throw tooMuch(`scrypt: at most ${bytes} bytes of memory (maxmem)`);
    return scryptSync(password, salt, keylen, copy);
  });
  const argon2Sync = crypto.argon2Sync;
  if (typeof argon2Sync !== 'function') return;
  put(crypto, 'argon2Sync', function (algorithm, parameters) {
    if (parameters === null || typeof parameters !== 'object') return argon2Sync(algorithm, parameters);
    const copy = own({ ...parameters });
    if (typeof copy.memory === 'number' && copy.memory * 1024 > bytes) throw tooMuch(`argon2: at most ${bytes} bytes of memory`);
    return argon2Sync(algorithm, copy);
  });
}

/** The most a Web Crypto job may ask for: each is then over in seconds, and others' jobs get their turn. */
const MOST = own({ iterations: 5_000_000, modulusLength: 4096, memory: 65_536, passes: 32, length: 131_072, outputLength: 131_072 });
const MOST_NAMES = ownKeys(MOST);
/** Bits of a key that one round of PBKDF2's iterations gives, for the larger hashes. */
const ROUND_BITS = 512;

/** Which arguments name an algorithm. One that does nothing with a number of the caller's is not here. */
const ALGORITHMS = own({
  encrypt: [0], decrypt: [0], sign: [0], verify: [0], digest: [0], generateKey: [0], deriveBits: [0], deriveKey: [0, 2], importKey: [2],
  wrapKey: [3], unwrapKey: [3, 4], encapsulateKey: [0, 2], encapsulateBits: [0], decapsulateKey: [0, 3], decapsulateBits: [0], exportKey: [], getPublicKey: [],
});

function boundSubtle(prototype) {
  const refuse = (what) => new NativeDOMException(`${what} is more than a lootless cell may use`, 'OperationError');
  // the numbers as they are now, on an object that has the rest from the caller's: Node reads them again
  const settle = (algorithm) => {
    if (algorithm === null || (typeof algorithm !== 'object' && typeof algorithm !== 'function')) return algorithm;
    const copy = setPrototypeOf({}, algorithm);
    for (let i = 0; i < MOST_NAMES.length; i++) {
      const name = MOST_NAMES[i];
      const given = algorithm[name];
      const value = given === undefined ? undefined : +given;
      if (value > MOST[name]) throw refuse(`${name}: ${value}`);
      defineProperty(copy, name, { value, enumerable: true });
    }
    return copy;
  };
  const names = ownKeys(prototype);
  for (let n = 0; n < names.length; n++) {
    const name = names[n];
    const original = typeof name === 'string' ? getOwnPropertyDescriptor(prototype, name).value : undefined;
    if (name === 'constructor' || typeof original !== 'function') continue;
    const places = ALGORITHMS[name];
    if (!places) {
      // a method of a later Node: what it takes has not been looked at
      defineProperty(prototype, name, { value: denied(`crypto.subtle.${name}`), writable: true, configurable: true, enumerable: true });
      continue;
    }
    const derives = name === 'deriveBits' || name === 'deriveKey';
    const replacement = async function (...args) {
      for (let i = 0; i < places.length; i++) if (places[i] < args.length) args[places[i]] = settle(args[places[i]]);
      if (derives) {
        if (name === 'deriveBits' && args[2] !== undefined && args[2] !== null) args[2] = +args[2];
        const bits = name === 'deriveBits' ? args[2] : args[2]?.length;
        if (bits > MOST.length) throw refuse(`length: ${bits}`);
        const iterations = args[0]?.iterations;
        if (bits > ROUND_BITS && iterations * ceil(bits / ROUND_BITS) > MOST.iterations) throw refuse(`iterations: ${iterations} for ${bits} bits`);
      }
      return apply(original, this, args);
    };
    defineProperty(replacement, 'name', { value: name, configurable: true });
    defineProperty(replacement, 'length', { value: original.length, configurable: true });
    defineProperty(prototype, name, { value: replacement, writable: true, configurable: true, enumerable: true });
  }
}

/**
 * Closes what is above. memory: the most (bytes) one call may take outside the heap.
 * Returns { read, late }: readFileSync for the module loader's hook, and late(id), to be called before a built-in module
 * reaches the cell's code. Modules few cells use are sealed only then: loading them costs more than starting a cell.
 */
export function sealShared(builtin, { memory }) {
  const fs = builtin('node:fs');
  const read = sealFiles(fs, fs.promises);
  sealHandles(builtin('node:net'), builtin('node:dgram'), builtin('node:async_hooks'));

  const done = own({});
  const { syncBuiltinESMExports } = builtin('node:module');
  const WHY = ': descriptors are shared with other cells';
  const close = (m, mod, names) => { for (let i = 0; i < names.length; i++) put(m, names[i], denied(`${mod}.${names[i]}`, WHY)); };
  const seals = own({
    crypto(m) {
      boundMemory(m, memory);
      onOwnThread(m, CRYPTO);
    },
    zlib(m) { onOwnThread(m, ZLIB); },
    // a stream answers with a descriptor's content (respondWithFD), over any connection, one made in memory too
    http2(m) { close(m, 'http2', ['connect', 'createServer', 'createSecureServer', 'performServerHandshake']); },
    tty(m) { close(m, 'tty', ['ReadStream', 'WriteStream']); },
  });
  const byId = own({ 'node:crypto': 'crypto', 'node:zlib': 'zlib', 'node:http2': 'http2', 'node:tty': 'tty', crypto: 'crypto', zlib: 'zlib', http2: 'http2', tty: 'tty' });
  const late = (id) => {
    const name = typeof id === 'string' ? byId[id] : undefined;
    if (name === undefined || done[name]) return;
    seals[name](builtin(name)); // thrown here, the module is not handed over, now or later
    syncBuiltinESMExports();
    done[name] = true;
  };

  // Web Crypto is made when it is first asked for, and so is its seal
  let web = false;
  const values = own({});
  const WEB = ['crypto', 'Crypto', 'CryptoKey', 'SubtleCrypto'];
  const getters = own({});
  for (let i = 0; i < WEB.length; i++) {
    const name = WEB[i];
    const d = getOwnPropertyDescriptor(globalThis, name);
    if (d?.get) getters[name] = d.get;
    else if (d) values[name] = d.value;
  }
  const open = () => {
    if (web) return;
    for (let i = 0; i < WEB.length; i++) if (getters[WEB[i]]) values[WEB[i]] = apply(getters[WEB[i]], globalThis, []);
    boundSubtle(getPrototypeOf(values.crypto.subtle));
    web = true;
  };
  for (let i = 0; i < WEB.length; i++) {
    const name = WEB[i];
    if (!(name in globalThis)) continue;
    defineProperty(globalThis, name, {
      get() { open(); return values[name]; },
      set(v) { open(); values[name] = v; },
      configurable: false,
      enumerable: name === 'crypto',
    });
  }
  // the same objects by the module's names (crypto.webcrypto, crypto.subtle)
  const crypto = seals.crypto;
  seals.crypto = (m) => {
    open();
    crypto(m);
  };
  return { read, late };
}
