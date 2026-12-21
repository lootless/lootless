// Remote sandbox host: runs sandboxes (process tier) and shards (cell tier) in a container separate from the app.
//
//   [app container: network on]  ──Unix socket (shared volume)──  [sandbox host container: --network none, memory cap]
//
// Why: the Node permission model has no network restriction and cannot limit off-heap memory (Buffer).
// Running sandboxes in a separate container with no network keeps them from reaching both the internet and internal services (localhost DB, etc.),
// and the container memory cap + OOM score adjustment confine a memory bomb to that sandbox.
// Relaxing seccomp to enable user namespaces is not used, since it hands the kernel attack surface to the attacker.
//
// Trust direction: the app (which holds the host-side broker and keys) only asks the sandbox host "what to launch".
// The sandbox host does not take execution flags (permissions, allowed read paths) from the request; it builds them from its own config.
import net from 'node:net';
import { fork } from 'node:child_process';
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
import { realpathSync, writeFileSync, chmodSync, rmSync, existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { positiveInt } from '../ratelimit.js';
import { minimalEnv, assertNoSecretsReadable } from './util.js';

const MAX_FRAME = 4 * 2 ** 20;
const ISOLATION_DIR = fileURLToPath(new URL('.', import.meta.url));
const SRC_DIR = fileURLToPath(new URL('..', import.meta.url));
const RUNTIMES = {
  sandbox: fileURLToPath(new URL('./runtime.js', import.meta.url)),
  shard: fileURLToPath(new URL('./shard-runtime.js', import.meta.url)),
  wasm: fileURLToPath(new URL('./wasm-runtime.js', import.meta.url)),
};

// ───────── Framing: 4-byte length + JSON ─────────

export function writeFrame(socket, obj) {
  if (socket.destroyed) return false;
  const body = Buffer.from(JSON.stringify(obj));
  const head = Buffer.alloc(4);
  head.writeUInt32BE(body.length);
  socket.write(Buffer.concat([head, body]));
  return true;
}

export function onFrames(socket, handler) {
  let buf = Buffer.alloc(0);
  socket.on('data', (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    while (buf.length >= 4) {
      const len = buf.readUInt32BE(0);
      if (len > MAX_FRAME) {
        socket.destroy(new Error('frame too large'));
        return;
      }
      if (buf.length < 4 + len) return;
      let msg;
      try {
        msg = JSON.parse(buf.subarray(4, 4 + len).toString('utf8'));
      } catch {
        socket.destroy(new Error('malformed frame'));
        return;
      }
      buf = buf.subarray(4 + len);
      handler(msg);
    }
  });
}

// ───────── Sandbox host (runs in a container with no network) ─────────

const SPAWN_KEYS = new Set(['t', 'kind', 'module', 'config']);
const WASM_CONFIG_KEYS = new Set(['instances', 'memoryLimit', 'cpuMs', 'timeoutMs', 'recycleAfter']);
const SHARD_CONFIG_KEYS = new Set(['cellMemoryMb', 'externalMemoryMb', 'maxCells', 'idleMs', 'maxRequests', 'logBytes', 'watchdogMs', 'wasm', 'warmCells']);

/**
 * @param {object} o
 * @param {string} o.socketPath   Unix socket path (on Windows, \\.\pipe\name)
 * @param {string} o.appDir       directory handler modules must live in (modules outside it are rejected)
 * @param {string[]} [o.allowRead] additional directories the sandbox may read
 * @param {number} [o.memoryLimitMb] V8 heap cap for process tier sandboxes
 * @param {number} [o.shardMemoryMb] heap cap for the shard main thread
 * @param {number} [o.maxChildren] cap on the number of sandboxes/shards running at once
 */
export const DEFAULT_LAUNCHER = '/usr/local/bin/lootless-nosocket';

/**
 * launcher: a program that starts each sandbox with socket() denied (deploy/sandbox/nosocket.c, built into the Docker
 * image). Without it, sandboxes in a --network none container still reach each other over loopback and can connect to
 * this host's control socket. Pass launcher: false only for development and tests.
 * maxChildren must stay below the container's pids_limit, or a compromised app could exhaust PIDs.
 */
const HOST_KEYS = new Set(['socketPath', 'appDir', 'allowRead', 'memoryLimitMb', 'shardMemoryMb', 'maxChildren', 'launcher', 'logger']);

export function startSandboxHost(options) {
  for (const k of Object.keys(options ?? {})) if (!HOST_KEYS.has(k)) throw new Error(`[lootless] unknown sandbox host option "${k}"`);
  const { socketPath, appDir, allowRead = [], memoryLimitMb = 64, shardMemoryMb = 256, maxChildren = 128, launcher = DEFAULT_LAUNCHER, logger = console } = options;
  if (launcher !== false) {
    if (typeof launcher !== 'string' || !path.isAbsolute(launcher)) throw new TypeError('[lootless] host.launcher must be an absolute path, or false');
    if (!existsSync(launcher)) {
      throw new Error(`[lootless] sandbox launcher not found at ${launcher}. Build the image from deploy/docker/Dockerfile, or pass launcher: false (development only: sandboxes can then open sockets)`);
    }
  }
  const root = realpathSync(path.resolve(appDir));
  const extra = allowRead.map((p) => realpathSync(path.resolve(p)));
  assertNoSecretsReadable([root, ...extra], { warn: typeof logger.warn === 'function' ? (line) => logger.warn(line) : undefined });
  positiveInt('host.memoryLimitMb', memoryLimitMb);
  positiveInt('host.shardMemoryMb', shardMemoryMb);
  positiveInt('host.maxChildren', maxChildren);
  let children = 0;

  const server = net.createServer((socket) => {
    let child = null;
    const fail = (reason) => {
      writeFrame(socket, { t: 'x', code: null, signal: null, error: reason });
      socket.end();
    };
    onFrames(socket, (msg) => {
      if (!child) {
        // the first frame must be a spawn request
        if (msg?.t !== 'spawn' || Object.keys(msg).some((k) => !SPAWN_KEYS.has(k)) || !Object.hasOwn(RUNTIMES, msg.kind)) return fail('bad spawn request');
        let modulePath;
        try {
          modulePath = realpathSync(path.resolve(String(msg.module)));
        } catch {
          return fail('module not found');
        }
        if (!modulePath.startsWith(root + path.sep)) return fail('module outside appDir');
        if (children >= maxChildren) return fail('too many sandboxes');

        // execution flags come from this host's config, not from the request
        const reads = [SRC_DIR, path.dirname(modulePath), ...extra];
        // with a launcher: launcher node [execArgv...] module [args...] (fork puts execArgv right after execPath)
        const execArgv = [...(launcher ? [process.execPath] : []), '--permission', ...reads.map((p) => `--allow-fs-read=${p}`)];
        const args = [pathToFileURL(modulePath).href];
        if (msg.kind === 'sandbox') {
          execArgv.push(`--max-old-space-size=${memoryLimitMb}`);
        } else if (msg.kind === 'wasm') {
          // Wasm runner: engines plus the JS heap; engine memories (64MB cap each) count against the container limit
          const cfg = msg.config && typeof msg.config === 'object' ? msg.config : {};
          if (Object.keys(cfg).some((k) => !WASM_CONFIG_KEYS.has(k)) || Object.values(cfg).some((v) => !Number.isSafeInteger(v) || v <= 0)) return fail('bad wasm config');
          execArgv.push('--max-old-space-size=256', '--expose-gc'); // the runner frees replaced engines promptly
          args.push(JSON.stringify(cfg));
        } else {
          const cfg = msg.config && typeof msg.config === 'object' ? msg.config : {};
          if (Object.keys(cfg).some((k) => !SHARD_CONFIG_KEYS.has(k))) return fail('bad shard config');
          execArgv.push('--allow-worker', `--allow-fs-read=${ISOLATION_DIR}`, `--max-old-space-size=${shardMemoryMb}`,
            '--disable-warning=SecurityWarning', '--disable-warning=ExperimentalWarning');
          args.push(JSON.stringify(cfg));
        }
        child = fork(RUNTIMES[msg.kind], args, { env: minimalEnv(), execPath: launcher || process.execPath, execArgv, serialization: 'json', stdio: ['ignore', 'pipe', 'pipe', 'ipc'] });
        children++;
        // if container memory runs low, make the kernel OOM killer kill the sandbox before the host daemon (Linux)
        if (process.platform === 'linux' && child.pid) {
          try {
            writeFileSync(`/proc/${child.pid}/oom_score_adj`, '1000');
          } catch {
            /* no permission -> ignore */
          }
        }
        child.on('message', (d) => writeFrame(socket, { t: 'm', d }));
        child.stdout.on('data', (c) => writeFrame(socket, { t: 'o', d: c.toString('base64') }));
        child.stderr.on('data', (c) => writeFrame(socket, { t: 'e', d: c.toString('base64') }));
        child.on('exit', (code, signal) => {
          children--;
          writeFrame(socket, { t: 'x', code, signal });
          socket.end();
        });
        child.on('error', () => child.kill('SIGKILL'));
        return;
      }
      if (msg?.t === 'm' && child.connected) child.send(msg.d);
      else if (msg?.t === 'k') child.kill('SIGKILL');
    });
    socket.on('close', () => child?.kill('SIGKILL'));
    socket.on('error', () => {});
  });

  return new Promise((resolve, reject) => {
    if (process.platform !== 'win32') rmSync(socketPath, { force: true });
    server.once('error', reject);
    server.listen(socketPath, () => {
      if (process.platform !== 'win32') chmodSync(socketPath, 0o600); // same user only may connect
      logger.info?.(`[lootless] sandbox host listening on ${socketPath}`);
      resolve(server);
    });
  });
}

// ───────── App side: remote fork (same shape as ChildProcess) ─────────

class RemoteChild extends EventEmitter {
  #socket;
  constructor(socketPath, spec) {
    super();
    this.stdout = new PassThrough();
    this.stderr = new PassThrough();
    this.exitCode = null;
    this.pid = undefined;
    this.#socket = net.connect(socketPath);
    this.#socket.on('error', (e) => this.#exit(null, null, e.message));
    this.#socket.on('close', () => this.#exit(null, null, 'disconnected'));
    writeFrame(this.#socket, { t: 'spawn', ...spec });
    onFrames(this.#socket, (msg) => {
      if (msg.t === 'm') this.emit('message', msg.d);
      else if (msg.t === 'o') this.stdout.write(Buffer.from(String(msg.d), 'base64'));
      else if (msg.t === 'e') this.stderr.write(Buffer.from(String(msg.d), 'base64'));
      else if (msg.t === 'x') this.#exit(msg.code, msg.signal, msg.error);
    });
  }

  get connected() {
    return this.exitCode === null && !this.#socket.destroyed;
  }

  send(msg) {
    if (!this.connected) throw Object.assign(new Error('channel closed'), { code: 'ERR_IPC_CHANNEL_CLOSED' });
    writeFrame(this.#socket, { t: 'm', d: msg });
    return true;
  }

  kill() {
    if (this.connected) writeFrame(this.#socket, { t: 'k' });
    this.#socket.end();
    // a host that hangs never closes its side
    setTimeout(() => this.#exit(null, 'SIGKILL'), 2_000).unref();
    return true;
  }

  #exit(code, signal, error) {
    if (this.exitCode !== null) return;
    this.exitCode = code ?? 1;
    if (error) this.stderr.write(`remote sandbox host: ${error}\n`);
    this.stdout.end();
    this.stderr.end();
    this.#socket.destroy();
    this.emit('exit', code, signal);
  }
}

/** Launcher used by the pool: kind is 'sandbox' (process tier) or 'shard' (cell tier) */
export function remoteLauncher(socketPath) {
  return (kind, modulePath, config) => new RemoteChild(socketPath, { kind, module: modulePath, config });
}
