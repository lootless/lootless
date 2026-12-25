// Wasm tier engine, shared by the app side (wasm.js) and the runner process (wasm-runtime.js).
// One Engine = one WebAssembly instance (linear memory capped at 64MB by the binary). A runner loads the handler file
// once and snapshots the instance; every request runs in an instance put back to that snapshot (glue.c holds one QuickJS
// runtime), and the host never runs two requests in one instance at the same time.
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
 * subtracts head(source).length from columns on line 1). Defines:
 *   - console, which collects output for the host to log;
 *   - Math.random, reseeded from the host for every request: requests start from one snapshot (below), so QuickJS's
 *     own generator would give every request the same sequence;
 *   - helpers for the program below.
 * Everything here is inside the sandbox: the host treats what it reports as untrusted.
 */
export const PRELUDE = `const ${L}=(()=>{const isArr=Array.isArray,parse=JSON.parse,imul=Math.imul,freeze=Object.freeze;const input=typeof __input==="string"?__input:"";try{delete globalThis.__input}catch{}let cfg={};try{cfg=parse(input)||{}}catch{}const logs=[];let left=8192;const fmt=(a)=>{if(typeof a==="string")return a;if(a instanceof Error)return String(a);try{const j=JSON.stringify(a);return j===undefined?String(a):j}catch{return String(a)}};const out=(level)=>(...a)=>{if(left<=0||logs.length>=100)return;const s=String(level+a.map(fmt).join(" ")).slice(0,Math.min(1000,left));left-=s.length;logs.push(s)};const describe=(e)=>e instanceof Error?String(e)+"\\n"+String(e.stack||""):"Uncaught "+fmt(e);const pick=(h)=>h&&typeof h==="object"&&h.default&&typeof h.default==="object"&&!Object.keys(h).some((k)=>typeof h[k]==="function")?h.default:h;let s0=1,s1=0,s2=0,s3=0;const rotl=(x,k)=>(x<<k)|(x>>>(32-k));const next=()=>{const r=imul(rotl(imul(s1,5),7),9)>>>0;const t=s1<<9;s2^=s0;s3^=s1;s1^=s2;s0^=s3;s2^=t;s3=rotl(s3,11);return r};Object.defineProperty(Math,"random",{value:function random(){return((next()>>>5)*67108864+(next()>>>6))/9007199254740992},writable:true,configurable:true,enumerable:false});const begin=(seed)=>{if(!isArr(seed)||seed.length!==4)throw new Error("lootless: no seed");s0=seed[0]|0;s1=seed[1]|0;s2=seed[2]|0;s3=seed[3]|0;if(!(s0|s1|s2|s3))s0=1;logs.length=0;left=8192};if(cfg.seed)begin(cfg.seed);const room=()=>{const n=cfg.room|0;if(n>0){let b=new ArrayBuffer(n);b=null}};globalThis.console=freeze({log:out(""),info:out(""),debug:out(""),warn:out("warn: "),error:out("error: ")});return freeze({input,logs,describe,pick,begin,parse,room})})();`;

// A file that starts with a "use strict" directive keeps it: the prelude would otherwise push it out of the prologue.
const STRICT = /^\s*(['"])use strict\1/;
/** What precedes the file on its first line. */
export function head(source) {
  return (STRICT.test(source) ? '"use strict";' : '') + PRELUDE;
}

// Failures the program reports itself start with this marker and carry JSON: { e: error text, l: console lines }.
// Anything else in a failure is QuickJS's own message (a resource limit, or an error thrown while loading the file).
export const REPORT = '\u0001';

// The broker call the program waits on after loading the file: the runner snapshots the instance there, and answers
// the call once per request, with the request.
export const READY = '__lootless_ready';

// QuickJS's own messages for resource limits, matched whole: a handler's error message that merely contains these words
// (for example echoing request data) stays a 500 with its log, instead of becoming a 503 without one.
const LIMIT = /^(?:InternalError|RangeError): (?:interrupted|out of memory|stack overflow|Maximum call stack size exceeded|string too long|invalid string length|invalid array length)$/;
export const isLimit = (firstLine) => LIMIT.test(firstLine);

/**
 * The program a runner loads: the handler file, which defines `const handlers = { name: async (ctx) => ... }` or is a
 * bundle that assigns its exports to `handlers` (esbuild --format=iife --global-name=handlers), then code that lists
 * the handlers, waits for a request (READY), and runs it. Output: JSON { v: value, l: logs }.
 *
 * Top-level code of the file therefore runs once per runner, not per request: every request starts from the state the
 * file left after loading (a snapshot), and nothing a request does survives it.
 */
export function program(source) {
  return `${head(source)}${source}
;(async () => {
  let all;
  let names;
  try {
    all = ${L}.pick(typeof handlers === 'undefined' ? undefined : handlers);
    names = all && typeof all === 'object' ? Object.getOwnPropertyNames(all).filter((k) => typeof all[k] === 'function').slice(0, 1000) : null;
  } catch (e) {
    throw '${REPORT}' + JSON.stringify({ e: ${L}.describe(e), l: ${L}.logs });
  }
  if (!names) throw '${REPORT}' + JSON.stringify({ e: 'no_handlers', l: ${L}.logs });
  const call = __call;
  ${L}.room();
  const req = ${L}.parse(await call('${READY}', JSON.stringify({ h: names, l: ${L}.logs })));
  ${L}.begin(req.seed);
  const fn = Object.hasOwn(all, req.handler) ? all[req.handler] : undefined;
  if (typeof fn !== 'function') throw '${REPORT}' + JSON.stringify({ e: 'Error: no handler "' + req.handler + '" in the file', l: ${L}.logs });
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

// The same file by indirect eval, only to locate a load error: QuickJS reports no location for a syntax error in the
// outer script. Locations then read <input>:line:col.
const LOCATE = `${PRELUDE}
;(async () => {
  try {
    (0, eval)(${L}.input + '\\n;void 0');
  } catch (e) {
    return JSON.stringify({ e: ${L}.describe(e), l: ${L}.logs });
  }
  return JSON.stringify({});
})()`;

/**
 * Load the file in an engine (in a runner, at startup). Returns { h: handler names, l: logs, snapshot } on success, or
 * { e: error text, l?, limit?, at? }; at: 'input' when the error was located by the eval form (frames read <input>).
 * After a failure the engine must not be used.
 */
export function load(engine, source, { memoryLimit, cpuMs }, seed) {
  engine.uses++;
  // headroom: a quarter of the request memory limit, at most 2MB
  const room = Math.min(2 * 2 ** 20, Math.floor(memoryLimit / 4));
  const state = engine.start(program(source), JSON.stringify({ seed, room }), memoryLimit, cpuMs * 1000);
  if (state === LJ.PENDING) {
    const calls = engine.calls;
    if (calls.length !== 1 || calls[0].id !== 0 || calls[0].op !== READY) return { e: 'the file calls the broker while loading; call it from handlers' };
    let r;
    try {
      r = JSON.parse(calls[0].args);
    } catch {
      return { e: 'unreadable result' };
    }
    engine.calls = [];
    return { h: r?.h, l: r?.l, snapshot: engine.snapshot() };
  }
  if (state !== LJ.ERROR) return { e: 'the file did not load' };
  const out = engine.output();
  if (out.startsWith(REPORT)) {
    try {
      const r = JSON.parse(out.slice(1));
      return { e: String(r?.e ?? 'error'), l: r?.l };
    } catch {
      return { e: 'unreadable error report' };
    }
  }
  const first = out.split('\n')[0];
  if (isLimit(first)) return { e: `${first} (while loading the file: within cpuMs and memoryLimitMb?)`, limit: true };
  // A syntax error or an error thrown at the top level: QuickJS gave no location; the eval form has one
  engine.uses++;
  if (engine.start(LOCATE, source, memoryLimit, cpuMs * 1000) === LJ.OK) {
    try {
      const r = JSON.parse(engine.output());
      if (r?.e !== undefined) return { e: String(r.e), l: r.l, at: 'input' };
    } catch {
      /* fall through */
    }
  }
  return { e: out };
}

/** Arguments of the broker calls made in one run of the engine, in bytes: this together, or a few of the longest one when that is more. */
const TOGETHER = 4 * 2 ** 20;
const FEW = 8;

export class Engine {
  constructor() {
    this.uses = 0;
    this.calls = [];
    this.callBytes = 0;
    this.most = Infinity; // bytes of one broker call's arguments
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
        // a call that is too large, or one of too many, is refused here: together they are more than the pipe to the app takes
        self.callBytes += opLen + argsLen + 64;
        if (argsLen > self.most || (self.most !== Infinity && (opLen > 256 || self.callBytes > Math.max(TOGETHER, FEW * self.most)))) {
          self.calls.push({ id, op: null });
          return;
        }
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

  /**
   * Snapshot of the whole instance after loading the file. Linear memory is the instance's only mutable state that
   * matters: the function table is fixed, and the one mutable global (the stack pointer) is back at its base between
   * calls that returned normally. After a trap it may not be: an engine that failed is replaced, never restored.
   */
  snapshot() {
    return new Uint8Array(this.memory.buffer).slice();
  }

  /** Put the instance back to the snapshot. False if its memory grew past it (wasm memory cannot shrink: replace it). */
  restore(snap) {
    if (this.memory.buffer.byteLength !== snap.length) return false;
    new Uint8Array(this.memory.buffer).set(snap);
    this.calls = [];
    this.clean = true;
    return true;
  }

  /** A new instance in the snapshot's state. */
  static fromSnapshot(snap) {
    const e = new Engine();
    const grow = (snap.length - e.memory.buffer.byteLength) / 65536;
    if (grow > 0) e.memory.grow(grow);
    if (!e.restore(snap)) throw new Error('[lootless] wasm snapshot does not fit a new instance');
    return e;
  }
}


/**
 * Engines for one process, each in the snapshot's state when idle. In-flight requests never share an engine. An engine
 * is put back to the snapshot as soon as its request ends (so an idle engine holds nothing of an earlier request, and
 * the copy is not on the next request's path); worn or unhealthy engines, and engines whose memory grew, are replaced.
 */
export class EnginePool {
  #idle = [];
  #waiters = [];
  #count = 0;
  #closed = false;
  #snapshot;

  #onReplace;

  constructor({ instances, recycleAfter, snapshot, onReplace = () => {} }) {
    this.instances = instances;
    this.recycleAfter = recycleAfter;
    this.#snapshot = snapshot;
    this.#onReplace = onReplace; // a dropped instance's memory is freed only by a GC: the runner triggers one
  }

  #make() {
    return Engine.fromSnapshot(this.#snapshot);
  }

  /** Requests waiting for an engine. */
  get waiting() {
    return this.#waiters.length;
  }

  warm() {
    while (this.#count < this.instances) {
      this.#idle.push(this.#make());
      this.#count++;
    }
  }

  acquire() {
    if (this.#closed) return Promise.resolve(null);
    const e = this.#idle.pop();
    if (e) return Promise.resolve(e);
    if (this.#count < this.instances) {
      this.#count++;
      return Promise.resolve(this.#make());
    }
    return new Promise((resolve) => this.#waiters.push(resolve));
  }

  release(engine, healthy) {
    let e = engine;
    if (!healthy || e.uses >= this.recycleAfter || !e.restore(this.#snapshot)) {
      this.#onReplace();
      try {
        e = this.#make();
      } catch {
        // no memory for a new instance: give up this slot rather than hand out a dirty engine
        this.#count--;
        const w = this.#waiters.shift();
        if (w) this.acquire().then(w);
        return;
      }
    }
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
 * Run one request to completion in an engine that is in the snapshot's state: the program is waiting on READY (call 0),
 * and answering it with the request starts the handler.
 * brokerCall(op, argsJson) → Promise<{ ok: boolean, data: string }> performs a broker call outside the sandbox
 * (directly on the app side, or by asking the app over IPC from a runner). Never receives the capability.
 * inTurn(run) → run()'s result: called around every run of the engine (a runner says first whose it is).
 * engine.over afterwards: ms of CPU by which the request went past its budget.
 * Returns the handler's JSON value or throws HttpError (503 for resource limits, 500 otherwise).
 */
export async function execute(engine, snapshot, input, { cpuMs, timeoutMs, maxMessageBytes = Infinity }, brokerCall, inTurn = async (run) => run()) {
  engine.uses++;
  engine.over = 0;
  // Engines come back from release() restored or new; anything else is not run (and is replaced on release)
  if (!engine.clean) throw new HttpError(503, 'Service unavailable');
  engine.clean = false;
  engine.most = maxMessageBytes;
  engine.callBytes = 0;
  const deadline = Date.now() + timeoutMs;
  // One CPU budget per request, spent across every run of the engine (found by an internal audit, 2026-12-18: re-arming
  // the full budget on each broker-call resume let a request burn about 50x its budget).
  let leftUs = cpuMs * 1000;
  const spend = (run) => inTurn(() => {
    if (leftUs <= 0) throw Object.assign(new HttpError(503, 'Service unavailable'), { limit: 'interrupted (cpu budget)' });
    const u0 = process.threadCpuUsage();
    try {
      return run(leftUs);
    } catch (e) {
      // The host's own stack overflowed inside the engine (deeply nested input, e.g. JSON.parse): a resource limit
      if (e instanceof RangeError) throw Object.assign(new HttpError(503, 'Service unavailable'), { limit: 'stack overflow (host)' });
      throw e;
    } finally {
      const u1 = process.threadCpuUsage();
      leftUs -= u1.user + u1.system - u0.user - u0.system;
      // one native call (indexOf over long strings) does not ask for the interrupt until it returns
      if (leftUs < 0) engine.over = Math.round(-leftUs / 1000);
    }
  });
  let state = await spend((us) => engine.resolve(0, true, input, us));
  while (state === LJ.PENDING) {
    const calls = engine.calls.splice(0);
    engine.callBytes = 0;
    if (calls.length === 0) throw new HttpError(500, 'pending without broker calls');
    let timer;
    const results = await Promise.race([
      Promise.all(calls.map((c) => (c.op === null ? Promise.resolve({ ok: false, data: 'too_large' }) : brokerCall(c.op, c.args)).then((r) => ({ id: c.id, ...r })))),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new HttpError(503, 'Service unavailable')), Math.max(0, deadline - Date.now()));
      }),
    ]).finally(() => clearTimeout(timer));
    for (const r of results) {
      state = await spend((us) => engine.resolve(r.id, r.ok, r.data, us));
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
