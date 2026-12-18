// 원격 샌드박스 호스트: 샌드박스(프로세스 등급)와 샤드(셀 등급)를 앱과 다른 컨테이너에서 실행한다.
//
//   [앱 컨테이너: 네트워크 O]  ──Unix 소켓(공유 볼륨)──  [샌드박스 호스트 컨테이너: --network none, 메모리 상한]
//
// 왜: Node 권한 모델에는 네트워크 제한이 없고, 힙 바깥 메모리(Buffer)도 제한하지 못한다.
// 샌드박스를 네트워크가 없는 별도 컨테이너에서 띄우면 외부 인터넷과 내부 서비스(localhost DB 등) 모두에 닿지 못하고,
// 컨테이너 메모리 상한 + OOM 점수 조정으로 메모리 폭탄을 그 샌드박스에 가둔다.
// seccomp를 완화해 사용자 네임스페이스를 여는 방식은 커널 공격 표면을 공격자에게 주므로 쓰지 않는다.
//
// 신뢰 방향: 앱(호스트 쪽 브로커·키 보유)이 샌드박스 호스트에 "무엇을 띄울지"만 요청한다.
// 샌드박스 호스트는 실행 플래그(권한·읽기 허용 경로)를 요청에서 받지 않고 자기 설정으로 만든다.
import net from 'node:net';
import { fork } from 'node:child_process';
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
import { realpathSync, writeFileSync, chmodSync, rmSync } from 'node:fs';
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
};

// ───────── 프레이밍: 4바이트 길이 + JSON ─────────

function writeFrame(socket, obj) {
  if (socket.destroyed) return false;
  const body = Buffer.from(JSON.stringify(obj));
  const head = Buffer.alloc(4);
  head.writeUInt32BE(body.length);
  socket.write(Buffer.concat([head, body]));
  return true;
}

function onFrames(socket, handler) {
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

// ───────── 샌드박스 호스트 (네트워크 없는 컨테이너에서 실행) ─────────

const SPAWN_KEYS = new Set(['t', 'kind', 'module', 'config']);
const SHARD_CONFIG_KEYS = new Set(['cellMemoryMb', 'externalMemoryMb', 'maxCells', 'idleMs', 'maxRequests', 'logBytes', 'watchdogMs', 'wasm', 'warmCells']);

/**
 * @param {object} o
 * @param {string} o.socketPath   Unix 소켓 경로 (Windows는 \\.\pipe\name)
 * @param {string} o.appDir       핸들러 모듈이 있어야 하는 디렉터리 (이 밖의 모듈은 거부)
 * @param {string[]} [o.allowRead] 샌드박스가 추가로 읽을 수 있는 디렉터리
 * @param {number} [o.memoryLimitMb] 프로세스 등급 샌드박스의 V8 힙 상한
 * @param {number} [o.shardMemoryMb] 샤드 메인 스레드 힙 상한
 * @param {number} [o.maxChildren] 동시에 띄울 수 있는 샌드박스·샤드 수 상한
 */
export function startSandboxHost({ socketPath, appDir, allowRead = [], memoryLimitMb = 64, shardMemoryMb = 256, maxChildren = 512, logger = console }) {
  const root = realpathSync(path.resolve(appDir));
  const extra = allowRead.map((p) => realpathSync(path.resolve(p)));
  assertNoSecretsReadable([root, ...extra]);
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
        // 첫 프레임은 반드시 spawn 요청
        if (msg?.t !== 'spawn' || Object.keys(msg).some((k) => !SPAWN_KEYS.has(k)) || !Object.hasOwn(RUNTIMES, msg.kind)) return fail('bad spawn request');
        let modulePath;
        try {
          modulePath = realpathSync(path.resolve(String(msg.module)));
        } catch {
          return fail('module not found');
        }
        if (!modulePath.startsWith(root + path.sep)) return fail('module outside appDir');
        if (children >= maxChildren) return fail('too many sandboxes');

        // 실행 플래그는 요청이 아니라 이 호스트의 설정으로 만든다
        const reads = [SRC_DIR, path.dirname(modulePath), ...extra];
        const execArgv = ['--permission', ...reads.map((p) => `--allow-fs-read=${p}`)];
        const args = [pathToFileURL(modulePath).href];
        if (msg.kind === 'sandbox') {
          execArgv.push(`--max-old-space-size=${memoryLimitMb}`);
        } else {
          const cfg = msg.config && typeof msg.config === 'object' ? msg.config : {};
          if (Object.keys(cfg).some((k) => !SHARD_CONFIG_KEYS.has(k))) return fail('bad shard config');
          execArgv.push('--allow-worker', `--allow-fs-read=${ISOLATION_DIR}`, `--max-old-space-size=${shardMemoryMb}`,
            '--disable-warning=SecurityWarning', '--disable-warning=ExperimentalWarning');
          args.push(JSON.stringify(cfg));
        }
        child = fork(RUNTIMES[msg.kind], args, { env: minimalEnv(), execArgv, serialization: 'json', stdio: ['ignore', 'pipe', 'pipe', 'ipc'] });
        children++;
        // 컨테이너 메모리가 부족하면 커널 OOM killer가 호스트 데몬보다 샌드박스를 먼저 죽이게 한다 (Linux)
        if (process.platform === 'linux' && child.pid) {
          try {
            writeFileSync(`/proc/${child.pid}/oom_score_adj`, '1000');
          } catch {
            /* 권한 없음 → 무시 */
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
      if (process.platform !== 'win32') chmodSync(socketPath, 0o600); // 같은 사용자만 연결
      logger.info?.(`[lootless] sandbox host listening on ${socketPath}`);
      resolve(server);
    });
  });
}

// ───────── 앱 쪽: 원격 fork (ChildProcess와 같은 모양) ─────────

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

/** 풀이 쓰는 실행기: kind는 'sandbox'(프로세스 등급) 또는 'shard'(셀 등급) */
export function remoteLauncher(socketPath) {
  return (kind, modulePath, config) => new RemoteChild(socketPath, { kind, module: modulePath, config });
}
