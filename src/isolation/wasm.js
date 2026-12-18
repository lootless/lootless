// Wasm tier: each request runs in a fresh QuickJS runtime inside a WebAssembly instance.
//
//   per request:   new JSRuntime (no state survives the request; no Node APIs, timers, or I/O exist inside)
//   per instance:  separate linear memory, hard-capped at 64MB by the binary; in-flight requests never share one
//   (production)   run the host inside the network-less sandbox container like the other tiers
//
// Compared with the process and cell tiers:
// - Dangerous APIs are absent by construction (allow-list), not sealed (deny-list): the only things inside are
//   ECMAScript built-ins, __input, and __call. There is nothing to audit when Node adds an API.
// - The capability token never enters the sandbox. __call(op, args) only names an op; the host attaches the
//   token, so a payload has no token to steal, replay, or forge.
// - Cost: a fresh runtime per request costs about 0.2ms, so per-request isolation is the default here.
// Trade-offs: QuickJS is an interpreter (much slower than V8 for heavy compute), and handlers are plain
// JavaScript with no imports, Node APIs, or npm packages. Only broker calls reach the outside.
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { HttpError } from '../errors.js';
import { positiveInt } from '../ratelimit.js';

const ENGINE = fileURLToPath(new URL('./vendor/quickjs.wasm', import.meta.url));
// Hash of the reproducible build (sh wasm/build.sh). The engine refuses to load if the file does not match.
export const ENGINE_SHA256 = '187a40e218a0e282712430e73a4bf7d8c13469f43f91c8664c3fd05fd2700485';
const KEYS = new Set(['source', 'instances', 'memoryLimitMb', 'cpuMs', 'timeoutMs', 'recycleAfter', 'maxMessageBytes']);
const LJ = { PENDING: 0, OK: 1, ERROR: 2, FAILED: 3 };
const enc = new TextEncoder();
const dec = new TextDecoder();

let compiled = null;
function engineModule() {
  if (compiled) return compiled;
  const bytes = readFileSync(ENGINE);
  const sha = createHash('sha256').update(bytes).digest('hex');
  if (sha !== ENGINE_SHA256) throw new Error(`[lootless] wasm engine hash mismatch (expected ${ENGINE_SHA256}, got ${sha}); rebuild with sh wasm/build.sh`);
  compiled = new WebAssembly.Module(bytes);
  return compiled;
}

/** The handler file is plain JavaScript that defines `const handlers = { name: async (ctx) => ... }`. */
function wrap(source) {
  return `${source}
;(async () => {
  const req = JSON.parse(__input);
  const fn = handlers[req.handler];
  if (typeof fn !== 'function') throw new Error('no such handler');
  const call = __call;
  const broker = Object.freeze({
    call: (op, args) => call(String(op), JSON.stringify(args ?? {})).then(JSON.parse, (reason) => { throw new Error(String(reason)); }),
  });
  const value = await fn(Object.freeze({ ...req.request, user: req.user, broker }));
  return JSON.stringify(value === undefined ? null : value);
})()`;
}

class Engine {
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

  #budget(cpuMs) {
    const u = process.threadCpuUsage();
    this.cpuDeadline = u.user + u.system + cpuMs * 1000;
    this.wallDeadline = Date.now() + Math.max(cpuMs * 20, 2_000);
  }

  start(source, input, memLimit, cpuMs) {
    const [sp, sl] = this.#put(source);
    const [ip, il] = this.#put(input);
    this.#budget(cpuMs);
    try {
      return this.instance.exports.lj_start(sp, sl, ip, il, memLimit, 256 * 1024);
    } finally {
      this.instance.exports.lj_free(sp);
      this.instance.exports.lj_free(ip);
    }
  }

  resolve(id, ok, data, cpuMs) {
    const [p, l] = this.#put(data);
    this.#budget(cpuMs);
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

export class WasmPool {
  #o;
  #source;
  #issue;
  #broker;
  #onEvent;
  #idle = [];
  #waiters = [];
  #engines = 0;
  #closed = false;

  constructor(options, { issue, broker, onEvent }) {
    for (const k of Object.keys(options)) if (!KEYS.has(k)) throw new Error(`[lootless] unknown wasm pool option "${k}"`);
    const file = options.source instanceof URL ? fileURLToPath(options.source) : path.resolve(String(options.source ?? ''));
    this.#source = wrap(readFileSync(file, 'utf8')); // read as text: handler code is never run in this process
    this.#o = {
      instances: positiveInt('wasm.instances', options.instances ?? 8),
      memoryLimit: positiveInt('wasm.memoryLimitMb', options.memoryLimitMb ?? 16) * 2 ** 20,
      cpuMs: positiveInt('wasm.cpuMs', options.cpuMs ?? 100),
      timeoutMs: positiveInt('wasm.timeoutMs', options.timeoutMs ?? 5_000),
      recycleAfter: positiveInt('wasm.recycleAfter', options.recycleAfter ?? 1_000),
      maxMessageBytes: positiveInt('wasm.maxMessageBytes', options.maxMessageBytes ?? 256 * 1024),
    };
    if (this.#o.memoryLimit >= 64 * 2 ** 20) throw new Error('[lootless] wasm.memoryLimitMb must be below the 64MB instance cap');
    engineModule(); // verify the engine hash at startup
    this.#issue = issue;
    this.#broker = broker;
    this.#onEvent = onEvent;
  }

  async warm() {
    while (this.#engines < this.#o.instances) {
      this.#idle.push(new Engine());
      this.#engines++;
    }
  }

  accessOf(op) {
    return this.#broker.accessOf(op);
  }

  /** Every request already gets a fresh runtime; nothing to release. */
  release() {}

  get stats() {
    return { engines: this.#engines, idle: this.#idle.length, waiting: this.#waiters.length };
  }

  async #acquire() {
    if (this.#closed) throw new HttpError(503, 'Service unavailable');
    const e = this.#idle.pop();
    if (e) return e;
    if (this.#engines < this.#o.instances) {
      this.#engines++;
      return new Engine();
    }
    return new Promise((resolve) => this.#waiters.push(resolve));
  }

  #releaseEngine(engine, healthy) {
    let e = engine;
    // Replace instances that were used many times, ended badly, or whose memory grew (wasm memory never shrinks).
    if (!healthy || e.uses >= this.#o.recycleAfter || e.memory.buffer.byteLength > 32 * 2 ** 20) e = new Engine();
    const w = this.#waiters.shift();
    if (w) w(e);
    else this.#idle.push(e);
  }

  async run({ user, session, handler, ops, request }) {
    const engine = await this.#acquire();
    if (!engine) throw new HttpError(503, 'Service unavailable');
    engine.uses++;
    const cap = this.#issue({ sub: user.id, sid: session, ops, aud: 'data-broker' });
    const input = JSON.stringify({ handler, user: { id: user.id }, request });
    const deadline = Date.now() + this.#o.timeoutMs;
    let healthy = true;
    try {
      let state = engine.start(this.#source, input, this.#o.memoryLimit, this.#o.cpuMs);
      while (state === LJ.PENDING) {
        const calls = engine.calls.splice(0);
        if (calls.length === 0) throw new Error('pending without broker calls');
        let timer;
        const results = await Promise.race([
          Promise.all(calls.map((c) => this.#brokerCall(cap, session, c))),
          new Promise((_, reject) => {
            timer = setTimeout(() => reject(new HttpError(503, 'Service unavailable')), Math.max(0, deadline - Date.now()));
          }),
        ]).finally(() => clearTimeout(timer));
        for (const r of results) {
          state = engine.resolve(r.id, r.ok, r.data, this.#o.cpuMs);
          if (state !== LJ.PENDING) break;
        }
      }
      if (state === LJ.OK) return JSON.parse(engine.output());
      const reason = engine.output();
      if (/interrupted|out of memory|stack overflow|call stack size|string too long|invalid string length|invalid array length/i.test(reason)) {
        this.#onEvent({ type: 'wasm_limit', session, reason: reason.slice(0, 80) });
        throw new HttpError(503, 'Service unavailable');
      }
      // The reason is attacker-influenced text: kept on the error for operators (500 messages are never sent to clients)
      throw new HttpError(500, reason.replace(/[\x00-\x1f\x7f]/g, ' ').slice(0, 200));
    } catch (e) {
      healthy = false;
      if (e instanceof HttpError) throw e;
      throw new HttpError(500);
    } finally {
      engine.end();
      this.#releaseEngine(engine, healthy);
    }
  }

  async #brokerCall(cap, session, c) {
    try {
      if (c.args.length > this.#o.maxMessageBytes) throw Object.assign(new Error('too large'), { status: 413, reason: 'too_large' });
      const value = await this.#broker.call(cap, c.op, JSON.parse(c.args), { expectSid: session });
      return { id: c.id, ok: true, data: JSON.stringify(value === undefined ? null : value) };
    } catch (e) {
      return { id: c.id, ok: false, data: Number.isInteger(e?.status) && e.status < 500 ? e.reason ?? 'denied' : 'internal error' };
    }
  }

  async close() {
    this.#closed = true;
    this.#idle = [];
    for (const w of this.#waiters.splice(0)) w(null);
  }
}

