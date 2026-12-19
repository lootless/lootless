// Wasm tier engine, shared by the app side (wasm.js) and the runner process (wasm-runtime.js).
// One Engine = one WebAssembly instance (linear memory capped at 64MB by the binary). Each request gets a fresh
// QuickJS runtime inside it (glue.c), and the host never runs two requests in one instance at the same time.
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { HttpError } from '../errors.js';

const ENGINE = fileURLToPath(new URL('./vendor/quickjs.wasm', import.meta.url));
// Hash of the reproducible build (sh wasm/build.sh). The engine refuses to load if the file does not match.
export const ENGINE_SHA256 = '187a40e218a0e282712430e73a4bf7d8c13469f43f91c8664c3fd05fd2700485';
export const LJ = { PENDING: 0, OK: 1, ERROR: 2, FAILED: 3 };
const enc = new TextEncoder();
const dec = new TextDecoder();

let compiled = null;
export function engineModule() {
  if (compiled) return compiled;
  const bytes = readFileSync(ENGINE);
  const sha = createHash('sha256').update(bytes).digest('hex');
  if (sha !== ENGINE_SHA256) throw new Error(`[lootless] wasm engine hash mismatch (expected ${ENGINE_SHA256}, got ${sha}); rebuild with sh wasm/build.sh`);
  compiled = new WebAssembly.Module(bytes);
  return compiled;
}

// Internal name for the prelude's helpers: a file defining the same top-level name would clash with it.
const L = '__lootless_prelude_9f2c';

/**
 * Runs before the handler file, on its first line (so line numbers in stack traces stay those of the file; the host
 * subtracts head(source).length from columns on line 1). Defines console, which collects output for the host to log,
 * and helpers for the wrappers below. Everything here is inside the sandbox: the host treats what it reports as untrusted.
 */
export const PRELUDE = `const ${L}=(()=>{const logs=[];let left=8192;const fmt=(a)=>{if(typeof a==="string")return a;if(a instanceof Error)return String(a);try{const j=JSON.stringify(a);return j===undefined?String(a):j}catch{return String(a)}};const out=(level)=>(...a)=>{if(left<=0||logs.length>=100)return;const s=String(level+a.map(fmt).join(" ")).slice(0,Math.min(1000,left));left-=s.length;logs.push(s)};const describe=(e)=>e instanceof Error?String(e)+"\\n"+String(e.stack||""):"Uncaught "+fmt(e);const pick=(h)=>h&&typeof h==="object"&&h.default&&typeof h.default==="object"&&!Object.keys(h).some((k)=>typeof h[k]==="function")?h.default:h;globalThis.console=Object.freeze({log:out(""),info:out(""),debug:out(""),warn:out("warn: "),error:out("error: ")});return Object.freeze({logs,describe,pick})})();`;

// A file that starts with a "use strict" directive keeps it: the prelude would otherwise push it out of the prologue.
const STRICT = /^\s*(['"])use strict\1/;
/** What precedes the file on its first line. */
export function head(source) {
  return (STRICT.test(source) ? '"use strict";' : '') + PRELUDE;
}

// Failures the wrappers report themselves start with this marker and carry JSON: { e: error text, l: console lines }.
// Anything else in a failure is QuickJS's own message (a resource limit, or an error thrown while loading the file).
export const REPORT = '\u0001';

// QuickJS's own messages for resource limits, matched whole: a handler's error message that merely contains these words
// (for example echoing request data) stays a 500 with its log, instead of becoming a 503 without one.
const LIMIT = /^(?:InternalError|RangeError): (?:interrupted|out of memory|stack overflow|Maximum call stack size exceeded|string too long|invalid string length|invalid array length)$/;
export const isLimit = (firstLine) => LIMIT.test(firstLine);

/**
 * The handler file is plain JavaScript that defines `const handlers = { name: async (ctx) => ... }`, or a bundle that
 * assigns its exports to `handlers` (esbuild --format=iife --global-name=handlers). Output: JSON { v: value, l: logs }.
 */
export function wrap(source) {
  return `${head(source)}${source}
;(async () => {
  const req = JSON.parse(__input);
  const all = ${L}.pick(typeof handlers === 'undefined' ? undefined : handlers);
  const fn = all && Object.hasOwn(all, req.handler) ? all[req.handler] : undefined;
  if (typeof fn !== 'function') throw '${REPORT}' + JSON.stringify({ e: 'Error: no handler "' + req.handler + '" in the file', l: ${L}.logs });
  const call = __call;
  const broker = Object.freeze({
    call: (op, args) => call(String(op), JSON.stringify(args ?? {})).then(JSON.parse, (reason) => { throw new Error(String(reason)); }),
  });
  let value;
  try {
    value = await fn(Object.freeze({ ...req.request, user: req.user, broker }));
  } catch (e) {
    throw '${REPORT}' + JSON.stringify({ e: ${L}.describe(e), l: ${L}.logs });
  }
  return JSON.stringify({ v: value === undefined ? null : value, l: ${L}.logs });
})()`;
}

// Loading check, in the same form as a request (so what loads here loads for requests): the handler names, or an error.
const LIST = `
;(async () => {
  try {
    const all = ${L}.pick(typeof handlers === 'undefined' ? undefined : handlers);
    if (!all || typeof all !== 'object') return JSON.stringify({ e: 'no_handlers', l: ${L}.logs });
    return JSON.stringify({ h: Object.getOwnPropertyNames(all).filter((k) => typeof all[k] === 'function').slice(0, 1000), l: ${L}.logs });
  } catch (e) {
    return JSON.stringify({ e: ${L}.describe(e), l: ${L}.logs });
  }
})()`;

// The same file by indirect eval, only for a location: QuickJS reports none for a syntax error in the outer script.
// Locations then read <input>:line:col.
const LOCATE = `${PRELUDE}
;(async () => {
  try {
    (0, eval)(__input + '\\n;void 0');
  } catch (e) {
    return JSON.stringify({ e: ${L}.describe(e), l: ${L}.logs });
  }
  return JSON.stringify({});
})()`;

/**
 * Load the file once without a request (in a runner, at startup): { h: handler names } or { e: error text, limit?, at? }.
 * at: 'input' when the error comes from the eval form (its frames read <input>; the eval wrapper's own read <handler>).
 */
export function inspect(engine, source, { memoryLimit, cpuMs }) {
  const once = (script, input) => {
    engine.uses++;
    const state = engine.start(script, input, memoryLimit, cpuMs * 1000);
    const out = engine.output();
    if (state === LJ.OK) {
      try {
        return JSON.parse(out);
      } catch {
        return { e: 'unreadable result' };
      }
    }
    if (state === LJ.PENDING) return { e: 'the file calls the broker while loading; call it from handlers' };
    const first = out.split('\n')[0];
    return isLimit(first) ? { e: `${first} (while loading the file: within cpuMs and memoryLimitMb?)`, limit: true } : { e: out };
  };
  const loaded = once(head(source) + source + LIST, '{}');
  if (loaded.e === undefined || loaded.limit || loaded.e === 'no_handlers') return loaded;
  const located = once(LOCATE, source);
  // If the eval form loads, the error is specific to the real form: report that one, without a location
  return located.e !== undefined && !located.limit ? { e: located.e, l: located.l ?? loaded.l, at: 'input' } : loaded;
}

export class Engine {
  constructor() {
    this.uses = 0;
    this.calls = [];
    this.cpuDeadline = 0;
    this.wallDeadline = 0;
    const self = this;
    const memView = () => new DataView(this.memory.buffer);
    const wasi = {
      // QuickJS needs a clock (Date.now, performance). Everything else from libc is a no-op: there is no I/O.
      clock_time_get(_id, _precision, out) {
        memView().setBigUint64(out, BigInt(Date.now()) * 1_000_000n, true);
        return 0;
      },
      fd_write(_fd, iovs, iovsLen, nwritten) {
        const v = memView();
        let n = 0;
        for (let i = 0; i < iovsLen; i++) n += v.getUint32(iovs + i * 8 + 4, true);
        v.setUint32(nwritten, n, true); // discard output
        return 0;
      },
      fd_close: () => 8, // EBADF
      fd_fdstat_get: () => 8,
      fd_seek: () => 8,
    };
    const lootless = {
      call(id, opPtr, opLen, argsPtr, argsLen) {
        const mem = new Uint8Array(self.memory.buffer);
        self.calls.push({ id, op: dec.decode(mem.subarray(opPtr, opPtr + opLen)), args: dec.decode(mem.subarray(argsPtr, argsPtr + argsLen)) });
      },
      // CPU budget in thread CPU time, not wall time: under load the OS may deschedule the thread, and a wall-clock
      // budget then cut off legitimate requests (seen as sporadic 503s in benchmarks). Wall time is only a loose backstop.
      interrupt: () => {
        const u = process.threadCpuUsage();
        return u.user + u.system > self.cpuDeadline || Date.now() > self.wallDeadline ? 1 : 0;
      },
    };
    const imports = { lootless, wasi_snapshot_preview1: wasi };
    // Fail closed: the binary may import only what is provided above.
    for (const imp of WebAssembly.Module.imports(engineModule())) {
      if (typeof imports[imp.module]?.[imp.name] !== 'function') throw new Error(`[lootless] wasm engine imports unexpected ${imp.module}.${imp.name}`);
    }
    this.instance = new WebAssembly.Instance(engineModule(), imports);
    this.memory = this.instance.exports.memory;
    this.instance.exports._initialize();
  }

  /**
   * Copy a string into wasm memory, NUL-terminated. QuickJS's parser expects a terminating NUL and reads past
   * the given length otherwise; without it, leftover bytes from an earlier request in the same instance were
   * parsed as source (found as a flaky SyntaxError). The trailing byte is always written explicitly.
   */
  #put(str) {
    const bytes = enc.encode(str);
    const ptr = this.instance.exports.lj_alloc(bytes.length + 1);
    if (!ptr) throw new HttpError(503, 'Service unavailable');
    const mem = new Uint8Array(this.memory.buffer);
    mem.set(bytes, ptr);
    mem[ptr + bytes.length] = 0;
    return [ptr, bytes.length];
  }

  output() {
    const e = this.instance.exports;
    const ptr = e.lj_out_ptr();
    return ptr ? dec.decode(new Uint8Array(this.memory.buffer, ptr, e.lj_out_len())) : '';
  }

  /** Arm the interrupt for one run of the engine. cpuUs is what is left of the request's budget, not a fresh budget. */
  #budget(cpuUs) {
    const u = process.threadCpuUsage();
    this.cpuDeadline = u.user + u.system + cpuUs;
    this.wallDeadline = Date.now() + Math.max(cpuUs / 50, 2_000);
  }

  start(source, input, memLimit, cpuUs) {
    const [sp, sl] = this.#put(source);
    const [ip, il] = this.#put(input);
    this.#budget(cpuUs);
    try {
      return this.instance.exports.lj_start(sp, sl, ip, il, memLimit, 256 * 1024);
    } finally {
      this.instance.exports.lj_free(sp);
      this.instance.exports.lj_free(ip);
    }
  }

  resolve(id, ok, data, cpuUs) {
    const [p, l] = this.#put(data);
    this.#budget(cpuUs);
    try {
      return this.instance.exports.lj_resolve(id, ok ? 1 : 0, p, l);
    } finally {
      this.instance.exports.lj_free(p);
    }
  }

  end() {
    this.instance.exports.lj_end();
    this.calls = [];
  }
}


/** Engines for one process. In-flight requests never share an engine; worn or unhealthy engines are replaced. */
export class EnginePool {
  #idle = [];
  #waiters = [];
  #count = 0;
  #closed = false;

  constructor({ instances, recycleAfter }) {
    this.instances = instances;
    this.recycleAfter = recycleAfter;
  }

  warm() {
    while (this.#count < this.instances) {
      this.#idle.push(new Engine());
      this.#count++;
    }
  }

  acquire() {
    if (this.#closed) return Promise.resolve(null);
    const e = this.#idle.pop();
    if (e) return Promise.resolve(e);
    if (this.#count < this.instances) {
      this.#count++;
      return Promise.resolve(new Engine());
    }
    return new Promise((resolve) => this.#waiters.push(resolve));
  }

  release(engine, healthy) {
    let e = engine;
    // Replace engines that were used many times, ended badly, or whose memory grew (wasm memory never shrinks).
    if (!healthy || e.uses >= this.recycleAfter || e.memory.buffer.byteLength > 32 * 2 ** 20) e = new Engine();
    const w = this.#waiters.shift();
    if (w) w(e);
    else this.#idle.push(e);
  }

  close() {
    this.#closed = true;
    this.#idle = [];
    for (const w of this.#waiters.splice(0)) w(null);
  }
}


/**
 * Run one request to completion in an engine.
 * brokerCall(op, argsJson) → Promise<{ ok: boolean, data: string }> performs a broker call outside the sandbox
 * (directly on the app side, or by asking the app over IPC from a runner). Never receives the capability.
 * Returns the handler's JSON value or throws HttpError (503 for resource limits, 500 otherwise).
 */
export async function execute(engine, source, input, { memoryLimit, cpuMs, timeoutMs }, brokerCall) {
  engine.uses++;
  const deadline = Date.now() + timeoutMs;
  // One CPU budget per request, spent across every run of the engine (found by an internal audit, 2026-12-18: re-arming
  // the full budget on each broker-call resume let a request burn about 50x its budget).
  let leftUs = cpuMs * 1000;
  const spend = (run) => {
    if (leftUs <= 0) throw Object.assign(new HttpError(503, 'Service unavailable'), { limit: 'interrupted (cpu budget)' });
    const u0 = process.threadCpuUsage();
    try {
      return run(leftUs);
    } finally {
      const u1 = process.threadCpuUsage();
      leftUs -= u1.user + u1.system - u0.user - u0.system;
    }
  };
  let state = spend((us) => engine.start(source, input, memoryLimit, us));
  while (state === LJ.PENDING) {
    const calls = engine.calls.splice(0);
    if (calls.length === 0) throw new HttpError(500, 'pending without broker calls');
    let timer;
    const results = await Promise.race([
      Promise.all(calls.map((c) => brokerCall(c.op, c.args).then((r) => ({ id: c.id, ...r })))),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new HttpError(503, 'Service unavailable')), Math.max(0, deadline - Date.now()));
      }),
    ]).finally(() => clearTimeout(timer));
    for (const r of results) {
      state = spend((us) => engine.resolve(r.id, r.ok, r.data, us));
      if (state !== LJ.PENDING) break;
    }
  }
  if (state === LJ.OK) {
    const out = JSON.parse(engine.output());
    return { value: out?.v ?? null, logs: out?.l };
  }
  let reason = engine.output();
  let logs;
  if (reason.startsWith(REPORT)) {
    try {
      const r = JSON.parse(reason.slice(1));
      reason = String(r?.e ?? 'error');
      logs = r?.l;
    } catch {
      reason = 'unreadable error report';
    }
  }
  // Only QuickJS's own first line decides: a stack frame or message further down must not turn an error into a 503
  const first = reason.split('\n')[0];
  if (isLimit(first)) throw Object.assign(new HttpError(503, 'Service unavailable'), { limit: first.slice(0, 80), logs });
  // The reason is attacker-influenced text: kept for operators (500 messages are never sent to clients)
  throw Object.assign(new HttpError(500, 'Internal Server Error'), { detail: reason.slice(0, 4000), logs });
}
