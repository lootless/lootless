// 샌드박스 프로세스 안에서 실행되는 런타임.
// 이 프로세스는 다음 상태로 시작된다 (pool.js 참고):
//   - Node 권한 모델: 파일 읽기는 허용된 코드 디렉터리만, 쓰기·프로세스 생성·워커·애드온 금지
//   - 환경변수 비어 있음 (시크릿 없음)
//   - 바깥과의 통로는 부모와의 IPC 채널 하나
// 여기 있는 코드는 언젠가 공격자에게 장악된다고 가정한다. 그래서 이 파일은 신뢰 경계 "안쪽"이다.

// Windows에서는 env를 비워서 넘겨도 libuv가 PATH, USERNAME, USERPROFILE 등 "필수" 변수를
// 부모에게서 복사해 넣는다. 핸들러 코드가 로드되기 전에 지운다 (기동에 필요한 SystemRoot류만 유지).
const KEEP_ENV = new Set(['SystemRoot', 'SYSTEMROOT', 'windir']);
for (const k of Object.keys(process.env)) if (!KEEP_ENV.has(k)) delete process.env[k];

const handlers = (await import(process.argv[2])).default;
const pendingCalls = new Map();
let seq = 0;

function brokerFor(cap) {
  return Object.freeze({
    call(op, args) {
      return new Promise((resolve, reject) => {
        const id = ++seq;
        pendingCalls.set(id, { resolve, reject });
        process.send({ t: 'call', id, cap, op, args });
      });
    },
  });
}

process.on('message', async (m) => {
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
      process.send({ t: 'res', id: m.id, ok: true, value: value === undefined ? null : value });
    } catch (e) {
      const status = Number.isInteger(e?.status) && e.status >= 400 && e.status < 500 ? e.status : 500;
      process.send({ t: 'res', id: m.id, ok: false, status, error: String(e?.message ?? e).slice(0, 200) });
    }
  }
});

// 부모(호스트)가 죽으면 IPC가 끊긴다. 고아 샌드박스로 남지 않도록 즉시 종료.
// (Windows는 부모를 죽여도 자식 프로세스가 함께 죽지 않는다.)
process.on('disconnect', () => process.exit(0));

process.send({ t: 'ready' });
