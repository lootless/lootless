// A sandbox process and the pipe to it (descriptor 3 there, src/isolation/link.js). The same shape as what
// child_process.fork gives, without Node's IPC channel (frames.js says why).
import { spawn } from 'node:child_process';
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
import { onFrames, writeFrame, MAX_FRAME } from './frames.js';

/**
 * How the messages of each kind of runtime are read (onFrames). A shard's own thread runs no one's code, so its frames
 * are never late; a sandbox's may wait behind a computation. A shard carries many users, and a wasm runner sends nothing
 * of its own accord: only the process tier's messages are kept to a share of the reader's time.
 */
export const READ = Object.freeze({
  shard: Object.freeze({ within: 3_000, total: 15_000 }),
  sandbox: Object.freeze({ within: 10_000, total: 30_000, share: 0.25 }),
  wasm: Object.freeze({ within: 10_000, total: 30_000 }),
});

/** Bytes a second read of what a sandbox writes to its output. Past it, the sandbox waits, not its parent. */
const OUTPUT_RATE = 2 ** 20;
function throttle(stream) {
  let from = 0;
  let got = 0;
  stream.on('data', (chunk) => {
    const now = performance.now();
    if (now - from >= 1_000) {
      from = now;
      got = 0;
    }
    got += chunk.length;
    if (got < OUTPUT_RATE) return;
    stream.pause();
    setTimeout(() => stream.resume(), Math.max(1, from + 1_000 - now));
  });
  return stream;
}

class SandboxProcess extends EventEmitter {
  #child;
  #pipe;
  #frames;
  constructor(command, args, env, read) {
    super();
    // 'overlapped': a pipe; on Windows, one that can be read and written at the same time
    this.#child = spawn(command, args, { env, stdio: ['ignore', 'pipe', 'pipe', 'overlapped'], windowsHide: true });
    // without a descriptor left for its pipes (EMFILE), a child has none, and its 'error' event follows
    this.stdout = this.#child.stdout ? throttle(this.#child.stdout) : new PassThrough().end();
    this.stderr = this.#child.stderr ? throttle(this.#child.stderr) : new PassThrough().end();
    this.#pipe = this.#child.stdio?.[3];
    this.#child.on('exit', (code, signal) => this.emit('exit', code, signal));
    this.#child.on('error', (e) => {
      this.emit('error', e);
      if (this.pid === undefined) this.emit('exit', null, null); // it never started
    });
    if (!this.#pipe) return;
    // the pipe's end, or a message that is not one, is the sandbox's end, and nothing more
    this.#pipe.on('error', () => {});
    this.#pipe.on('close', () => this.kill());
    this.#frames = onFrames(this.#pipe, (m, length) => this.emit('message', m, length), read);
  }

  /** Whether a message from it is only partly there. */
  get receiving() {
    return this.#frames?.unfinished === true;
  }
  get pid() {
    return this.#child.pid;
  }
  get exitCode() {
    return this.#child.exitCode;
  }
  get signalCode() {
    return this.#child.signalCode;
  }
  get connected() {
    return this.exitCode === null && this.signalCode === null && this.#pipe?.destroyed === false;
  }

  /** Throws when the channel is closed, or for a message that is not JSON or longer than MAX_FRAME. */
  send(message) {
    if (!this.connected) throw Object.assign(new Error('channel closed'), { code: 'ERR_IPC_CHANNEL_CLOSED' });
    return writeFrame(this.#pipe, message, MAX_FRAME);
  }

  kill() {
    // one that never started has no number of its own to signal
    return this.pid !== undefined && this.#child.kill('SIGKILL');
  }
}

/**
 * Starts a sandbox runtime. The permission model does not reach node:sqlite, which reads and writes any file the
 * user may, so it is switched off here; the runtimes seal it as well (seal.js).
 * kind: 'sandbox', 'shard', or 'wasm' (READ)
 * launcher: a program that starts Node for the sandbox (deploy/sandbox/nosocket.c)
 */
export function startSandbox(kind, runtime, args, { env, execArgv, launcher = null }) {
  const node = [...(process.allowedNodeEnvironmentFlags.has('--experimental-sqlite') ? ['--no-experimental-sqlite'] : []), ...execArgv, runtime, ...args];
  return launcher ? new SandboxProcess(launcher, [process.execPath, ...node], env, READ[kind]) : new SandboxProcess(process.execPath, node, env, READ[kind]);
}
