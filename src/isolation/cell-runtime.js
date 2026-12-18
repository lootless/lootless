// 셀(사용자 전용 워커 스레드 = 별도 V8 isolate) 안에서 실행되는 런타임.
// 프로토콜은 프로세스 등급의 runtime.js와 같고, 통로만 IPC 대신 parentPort다.
// 순서가 중요하다: 봉인 → 핸들러 로드. 핸들러 모듈의 최상위 코드도 봉인된 상태에서 실행된다.
import { sealCell } from './seal.js';

const { parentPort, workerData } = process.getBuiltinModule('node:worker_threads');
sealCell({ wasm: workerData.wasm === true });

const handlers = (await import(workerData.handlerUrl)).default;
const pendingCalls = new Map();
let seq = 0;

function brokerFor(cap) {
  return Object.freeze({
    call(op, args) {
      return new Promise((resolve, reject) => {
        const id = ++seq;
        pendingCalls.set(id, { resolve, reject });
        parentPort.postMessage({ t: 'call', id, cap, op, args });
      });
    },
  });
}

parentPort.on('message', async (m) => {
  if (m?.t === 'ret') {
    const p = pendingCalls.get(m.id);
    if (!p) return;
    pendingCalls.delete(m.id);
    if (m.ok) p.resolve(m.value);
    else p.reject(Object.assign(new Error(m.error), { status: m.status }));
    return;
  }
  if (m?.t === 'req') {
    const { handler, ...request } = m.payload;
    try {
      const fn = handlers[handler];
      if (typeof fn !== 'function') throw Object.assign(new Error('no such handler'), { status: 500 });
      const value = await fn({ ...request, broker: brokerFor(m.cap) });
      parentPort.postMessage({ t: 'res', id: m.id, ok: true, value: value === undefined ? null : value });
    } catch (e) {
      const status = Number.isInteger(e?.status) && e.status >= 400 && e.status < 500 ? e.status : 500;
      parentPort.postMessage({ t: 'res', id: m.id, ok: false, status, error: String(e?.message ?? e).slice(0, 200) });
    }
  }
});
