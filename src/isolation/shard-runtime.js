// 샤드 프로세스: 여러 사용자의 셀(워커 isolate)을 담는 OS 프로세스.
// 실행 조건 (cells.js 참고): --permission (+ --allow-worker, 코드 디렉터리 읽기만), env 없음, 힙 상한,
// WebAssembly는 셀 봉인에서 비활성 (옵션으로 허용 가능).
//
// 신뢰 경계: 셀은 신뢰하지 않는다. 샤드는 셀보다 한 단계 안쪽이지만, 호스트도 샤드를 완전히 믿지 않는다
// (호스트는 샤드가 주장하는 세션이 실제로 그 샤드에 배정된 세션인지 확인한다).
import { Worker } from 'node:worker_threads';
import { sanitizeLogText } from './util.js';

const KEEP_ENV = new Set(['SystemRoot', 'SYSTEMROOT', 'windir']);
for (const k of Object.keys(process.env)) if (!KEEP_ENV.has(k)) delete process.env[k];
process.on('disconnect', () => process.exit(0));

const handlerUrl = process.argv[2];
const cfg = JSON.parse(process.argv[3]);
const CELL_RUNTIME = new URL('./cell-runtime.js', import.meta.url);
const MB = 2 ** 20;

/** session → cell (배정된 셀) */
const cells = new Map();
/** 미리 만들어 둔 미배정 셀: 봉인과 핸들러 로드까지 끝난 상태. 한 번 배정되면 다른 사용자에게 재사용하지 않는다. */
const warm = [];
let cellSeq = 0;

function send(m) {
  if (process.connected) process.send(m);
}

function log(cell, chunk) {
  if (cell.logLeft <= 0) return;
  const text = chunk.toString('utf8', 0, Math.min(chunk.length, cell.logLeft));
  cell.logLeft -= chunk.length;
  for (const line of sanitizeLogText(text).split('\n')) if (line) send({ t: 'log', line: `[cell#${cell.id}] ${line}` });
  if (cell.logLeft <= 0) send({ t: 'log', line: `[cell#${cell.id}] (log limit reached; further output dropped)` });
}

function createCell() {
  const worker = new Worker(CELL_RUNTIME, {
    workerData: { handlerUrl, wasm: cfg.wasm === true },
    env: {},
    resourceLimits: { maxOldGenerationSizeMb: cfg.cellMemoryMb, maxYoungGenerationSizeMb: 8, stackSizeMb: 4 },
    stdout: true,
    stderr: true,
  });
  const cell = { id: ++cellSeq, session: null, worker, pending: new Set(), requests: 0, lastUsed: Date.now(), logLeft: cfg.logBytes, dead: false };
  worker.stdout.on('data', (c) => log(cell, c));
  worker.stderr.on('data', (c) => log(cell, c));
  worker.on('message', (m) => onCellMessage(cell, m));
  // 처리되지 않은 예외·OOM → 곧 'exit'. 사유는 진단용으로 남긴다 (공격자 통제 문자열이므로 정화·길이 제한)
  worker.on('error', (e) => send({ t: 'log', line: `[cell#${cell.id}] crashed: ${sanitizeLogText(String(e?.code ?? '') + ' ' + String(e?.message ?? e)).slice(0, 300)}` }));
  worker.on('exit', () => destroy(cell, 'exited'));
  return cell;
}

function assign(session) {
  let cell;
  while ((cell = warm.shift()) && cell.dead);
  cell ??= createCell();
  cell.session = session;
  cell.lastUsed = Date.now();
  cells.set(session, cell);
  setImmediate(refillWarm);
  return cell;
}

function refillWarm() {
  while (warm.length < cfg.warmCells && cells.size + warm.length < cfg.maxCells) warm.push(createCell());
}

function destroy(cell, reason) {
  if (cell.dead) return;
  cell.dead = true;
  const w = warm.indexOf(cell);
  if (w !== -1) warm.splice(w, 1);
  if (cell.session !== null && cells.get(cell.session) === cell) cells.delete(cell.session);
  cell.worker.terminate().catch(() => {});
  for (const id of cell.pending) send({ t: 'res', id, ok: false, status: 503 });
  cell.pending.clear();
  if (cell.session !== null) send({ t: 'cell-exit', session: cell.session, reason });
}

function onCellMessage(cell, m) {
  if (!m || typeof m !== 'object') return;
  if (m.t === 'res' && cell.pending.has(m.id)) {
    cell.pending.delete(m.id);
    send({ t: 'res', id: m.id, ok: m.ok === true, value: m.value, status: m.status, error: m.error });
    if (cell.requests >= cfg.maxRequests && cell.pending.size === 0) destroy(cell, 'max_requests');
  } else if (m.t === 'call') {
    // 세션은 셀이 주장하는 값이 아니라 샤드가 아는 배정 정보로 붙인다
    send({ t: 'call', id: m.id, session: cell.session, cap: m.cap, op: m.op, args: m.args });
  }
}

function evictIdle() {
  for (const cell of cells.values()) {
    if (cell.pending.size === 0) {
      destroy(cell, 'evicted');
      return true;
    }
  }
  return false;
}

process.on('message', (m) => {
  if (!m || typeof m !== 'object') return;
  if (m.t === 'req') {
    let cell = cells.get(m.session);
    if (!cell) {
      if (cells.size >= cfg.maxCells && !evictIdle()) return send({ t: 'res', id: m.id, ok: false, status: 503 });
      cell = assign(m.session);
    }
    cell.pending.add(m.id);
    cell.requests++;
    cell.lastUsed = Date.now();
    cell.worker.postMessage({ t: 'req', id: m.id, cap: m.cap, payload: m.payload });
  } else if (m.t === 'ret') {
    cells.get(m.session)?.worker.postMessage({ t: 'ret', id: m.id, ok: m.ok, value: m.value, status: m.status, error: m.error });
  } else if (m.t === 'kill') {
    const cell = cells.get(m.session);
    if (cell) destroy(cell, m.reason ?? 'killed');
  }
});

// 감시자: 힙 상한(resourceLimits)이 잡지 못하는 힙 바깥 메모리(Buffer/ArrayBuffer)를 셀별로 측정해 초과 셀만 종료.
// 셀은 이 감시자를 끌 수 없다 (샤드 메인 스레드에서 실행).
const watchdog = setInterval(async () => {
  const now = Date.now();
  for (const cell of cells.values()) {
    if (cell.pending.size === 0 && now - cell.lastUsed > cfg.idleMs) {
      destroy(cell, 'idle');
      continue;
    }
    try {
      const s = await cell.worker.getHeapStatistics();
      if (s.external_memory > cfg.externalMemoryMb * MB) destroy(cell, 'external_memory');
    } catch {
      /* 이미 종료됨 */
    }
  }
}, cfg.watchdogMs);
watchdog.unref();

refillWarm();
send({ t: 'ready' });
