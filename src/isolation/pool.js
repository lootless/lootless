// 사용자 단위 샌드박스 풀.
// - 미리 데워 둔 프로세스를 사용자에게 배정하고, 한 번 배정된 샌드박스는 다른 사용자에게 절대 재사용하지 않는다.
// - 장악된 샌드박스가 볼 수 있는 것은 그 사용자의 요청뿐이다 ("뚫려도 자기 데이터뿐").
// - 요청 수 상한/유휴 시간이 지나면 폐기한다 (지속 침투 방지).
import { fork } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import path from 'node:path';
import { HttpError } from '../errors.js';
import { positiveInt } from '../ratelimit.js';
import { assertNoSecretsReadable } from './util.js';
import { remoteLauncher } from './remote.js';

const RUNTIME = fileURLToPath(new URL('./runtime.js', import.meta.url));
const SRC_DIR = fileURLToPath(new URL('..', import.meta.url));
const POOL_KEYS = new Set(['module', 'allowRead', 'size', 'maxRequests', 'idleMs', 'timeoutMs', 'maxMessageBytes', 'env', 'memoryLimitMb', 'logBytes', 'log', 'remote']);
let sandboxSeq = 0;

/** Windows에서 node.exe 기동에 필요한 최소 변수만. 시크릿이 될 수 있는 값은 넣지 않는다. */
function minimalEnv() {
  if (process.platform !== 'win32') return {};
  const env = {};
  for (const k of ['SystemRoot', 'SYSTEMROOT', 'windir']) if (process.env[k]) env[k] = process.env[k];
  return env;
}

export class SandboxPool {
  #opts;
  #issue;
  #broker;
  #onEvent;
  #idle = [];
  #bySession = new Map();
  #all = new Set();
  #reqSeq = 0;
  #closed = false;
  #sweeper;
  #launch;

  constructor(options, { issue, broker, onEvent }) {
    for (const k of Object.keys(options)) if (!POOL_KEYS.has(k)) throw new Error(`[lootless] unknown sandbox pool option "${k}"`);
    const modulePath = options.module instanceof URL ? fileURLToPath(options.module) : path.resolve(String(options.module));
    const extraRead = (options.allowRead ?? []).map((p) => path.resolve(p));
    assertNoSecretsReadable([path.dirname(modulePath), ...extraRead]);
    this.#opts = {
      modulePath,
      allowRead: [...new Set([SRC_DIR, path.dirname(modulePath), ...(options.allowRead ?? []).map((p) => path.resolve(p))])],
      size: options.size ?? 2,
      maxRequests: positiveInt('pool.maxRequests', options.maxRequests ?? 1_000),
      idleMs: positiveInt('pool.idleMs', options.idleMs ?? 300_000),
      timeoutMs: positiveInt('pool.timeoutMs', options.timeoutMs ?? 5_000),
      maxMessageBytes: positiveInt('pool.maxMessageBytes', options.maxMessageBytes ?? 256 * 1024),
      env: { ...minimalEnv(), ...(options.env ?? {}) },
      // 장악된 샌드박스가 메모리를 무한정 할당해 호스트를 OOM으로 쓰러뜨리지 못하게 힙 상한을 둔다.
      memoryLimitMb: positiveInt('pool.memoryLimitMb', options.memoryLimitMb ?? 64),
      // 샌드박스 출력은 공격자가 통제할 수 있다: 샌드박스당 총량 상한 + 제어문자 제거 + 접두사 (로그 주입·도배 방지)
      logBytes: positiveInt('pool.logBytes', options.logBytes ?? 16 * 1024),
      log: options.log ?? ((line) => process.stderr.write(`${line}\n`)),
    };
    // remote: 원격 샌드박스 호스트의 소켓 경로 (네트워크 없는 컨테이너에서 실행; src/isolation/remote.js)
    if (options.remote !== undefined && typeof options.remote !== 'string') throw new TypeError('[lootless] pool.remote must be a socket path');
    this.#launch = options.remote ? remoteLauncher(options.remote) : null;
    if (typeof this.#opts.log !== 'function') throw new TypeError('[lootless] pool.log must be a function');
    if (!Number.isSafeInteger(this.#opts.size) || this.#opts.size < 0) throw new TypeError('[lootless] pool.size must be a non-negative integer');
    this.#issue = issue;
    this.#broker = broker;
    this.#onEvent = onEvent;
    this.#refill();
    this.#sweeper = setInterval(() => this.#sweepIdle(), Math.min(this.#opts.idleMs, 30_000));
    this.#sweeper.unref();
  }

  /** 미리 데워 둔 샌드박스가 모두 준비될 때까지 대기 (벤치마크/테스트용) */
  async warm() {
    await Promise.all(this.#idle.map((sb) => sb.ready));
  }

  get stats() {
    return { idle: this.#idle.length, assigned: this.#bySession.size, total: this.#all.size };
  }

  #spawn() {
    const execArgv = [
      '--permission',
      ...this.#opts.allowRead.map((p) => `--allow-fs-read=${p}`),
      `--max-old-space-size=${this.#opts.memoryLimitMb}`,
    ];
    // 원격 모드: 실행 플래그는 샌드박스 호스트가 자기 설정으로 만든다 (여기서 계산한 execArgv는 쓰지 않음)
    const child = this.#launch
      ? this.#launch('sandbox', this.#opts.modulePath)
      : fork(RUNTIME, [pathToFileURL(this.#opts.modulePath).href], {
          env: this.#opts.env,
          execArgv,
          serialization: 'json',
          stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
        });
    const sb = { id: ++sandboxSeq, child, session: null, requests: 0, lastUsed: Date.now(), pending: new Map(), dead: false, logLeft: this.#opts.logBytes };
    for (const stream of [child.stdout, child.stderr]) stream.on('data', (chunk) => this.#log(sb, chunk));
    sb.ready = new Promise((resolve, reject) => {
      const onMsg = (m) => {
        if (m?.t === 'ready') {
          child.off('message', onMsg);
          resolve();
        }
      };
      child.on('message', onMsg);
      child.once('exit', (code) => reject(new Error(`sandbox exited during startup (code ${code})`)));
    });
    sb.ready.catch(() => {});
    child.on('message', (m) => this.#onMessage(sb, m));
    child.on('exit', () => this.#onExit(sb));
    child.on('error', () => this.#kill(sb));
    this.#all.add(sb);
    return sb;
  }

  #log(sb, chunk) {
    if (sb.logLeft <= 0) return;
    const text = chunk.toString('utf8', 0, Math.min(chunk.length, sb.logLeft));
    sb.logLeft -= chunk.length;
    // 제어문자(ANSI 이스케이프, CR 등)를 지워 가짜 로그 줄이나 터미널 조작을 막는다
    const clean = text.replace(/[\x00-\x08\x0b-\x1f\x7f\u2028\u2029]/g, '');
    for (const line of clean.split('\n')) if (line) this.#opts.log(`[sandbox#${sb.id}] ${line}`);
    if (sb.logLeft <= 0) this.#opts.log(`[sandbox#${sb.id}] (log limit reached; further output dropped)`);
  }

  #refill() {
    if (this.#closed) return;
    while (this.#idle.length < this.#opts.size) this.#idle.push(this.#spawn());
  }

  #acquire(session) {
    let sb = this.#bySession.get(session);
    if (sb && !sb.dead) return sb;
    sb = this.#idle.shift() ?? this.#spawn(); // 풀이 비었으면 콜드 스타트
    sb.session = session;
    this.#bySession.set(session, sb);
    queueMicrotask(() => this.#refill());
    return sb;
  }

  /**
   * 샌드박스에서 핸들러 실행.
   * user: 인증된 사용자. 샌드박스로는 id만 전달한다 (해시·토큰 등 사용자 객체의 다른 필드는 넘기지 않음).
   */
  async run({ user, session, handler, ops, request }) {
    if (this.#closed) throw new HttpError(503, 'Service unavailable');
    const sb = this.#acquire(session);
    await sb.ready;
    const cap = this.#issue({ sub: user.id, sid: session, ops, aud: 'data-broker' });
    const id = ++this.#reqSeq;
    sb.requests++;
    sb.lastUsed = Date.now();

    const result = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        // 무한 루프 등으로 응답이 없으면 샌드박스 자체를 폐기
        this.#onEvent({ type: 'sandbox_timeout', session });
        this.#kill(sb);
        reject(new HttpError(503, 'Service unavailable'));
      }, this.#opts.timeoutMs);
      sb.pending.set(id, { resolve, reject, timer });
      sb.child.send({ t: 'req', id, cap, payload: { handler, user: { id: user.id }, ...request } });
    });

    if (sb.requests >= this.#opts.maxRequests) this.#retire(sb);
    return result;
  }

  async #onMessage(sb, m) {
    if (!m || typeof m !== 'object') return;
    if (m.t === 'res') {
      const p = sb.pending.get(m.id);
      if (!p) return;
      sb.pending.delete(m.id);
      clearTimeout(p.timer);
      if (m.ok) p.resolve(m.value);
      else p.reject(new HttpError(m.status ?? 500, m.status && m.status < 500 ? 'Request failed' : undefined));
      return;
    }
    if (m.t === 'call') {
      // 샌드박스가 보낸 모든 필드는 신뢰하지 않는다. 범위는 서명된 cap과 이 샌드박스의 배정 세션으로만 결정.
      let reply;
      try {
        if (JSON.stringify(m.args ?? null).length > this.#opts.maxMessageBytes) throw Object.assign(new Error('too large'), { status: 413 });
        const value = await this.#broker.call(m.cap, m.op, m.args, { expectSid: sb.session });
        reply = { t: 'ret', id: m.id, ok: true, value: value === undefined ? null : value };
      } catch (e) {
        const status = Number.isInteger(e?.status) ? e.status : 500;
        reply = { t: 'ret', id: m.id, ok: false, status, error: status < 500 ? e.reason ?? 'denied' : 'internal error' };
      }
      if (!sb.dead) sb.child.send(reply);
    }
  }

  #retire(sb) {
    if (this.#bySession.get(sb.session) === sb) this.#bySession.delete(sb.session);
    if (sb.pending.size === 0) this.#kill(sb);
    else sb.retiring = true;
  }

  #kill(sb) {
    if (sb.dead) return;
    sb.dead = true;
    sb.child.kill('SIGKILL');
  }

  #onExit(sb) {
    sb.dead = true;
    this.#all.delete(sb);
    this.#idle = this.#idle.filter((x) => x !== sb);
    if (this.#bySession.get(sb.session) === sb) this.#bySession.delete(sb.session);
    for (const p of sb.pending.values()) {
      clearTimeout(p.timer);
      p.reject(new HttpError(503, 'Service unavailable'));
    }
    sb.pending.clear();
    this.#refill();
  }

  #sweepIdle() {
    const now = Date.now();
    for (const sb of this.#bySession.values()) {
      if (now - sb.lastUsed > this.#opts.idleMs && sb.pending.size === 0) this.#retire(sb);
    }
  }

  async close() {
    this.#closed = true;
    clearInterval(this.#sweeper);
    const exits = [...this.#all].map((sb) => new Promise((r) => (sb.dead && sb.child.exitCode !== null ? r() : sb.child.once('exit', r))));
    for (const sb of this.#all) this.#kill(sb);
    await Promise.all(exits);
  }
}
