// 셀(워커 isolate) 봉인.
// 셀은 같은 프로세스 안의 스레드라서, 프로세스 전체에 영향을 주는 API를 쓰면 다른 사용자의 셀까지 건드릴 수 있다.
// Node 권한 모델이 막지 않는 것들을 사용자 코드가 로드되기 전에 봉인한다.
//
// ⚠ 이것은 차단 목록이다. 새 Node 버전이 프로세스 전역 API를 추가하면 구멍이 된다.
//   그래서 test/cells.test.js의 "API 표면 감사"가 셀에서 보이는 모든 API를 스냅샷과 비교해,
//   검토되지 않은 API가 나타나면 실패하게 한다. 이 파일을 고칠 때는 그 스냅샷도 함께 검토할 것.
//
// 이 모듈은 봉인 대상 모듈을 정적으로 import하지 않는다 (ESM 네임스페이스가 봉인 전 값을 붙잡지 않도록).

export const DENY = Object.freeze({
  'node:worker_threads': ['Worker'], // 중첩 워커: 셀의 메모리 상한을 벗어남
  'node:v8': ['setFlagsFromString', 'writeHeapSnapshot', 'getHeapSnapshot', 'setHeapSnapshotNearHeapLimit'], // 프로세스 전역 V8 플래그, 힙 덤프
  'node:os': ['setPriority', 'userInfo', 'networkInterfaces', 'hostname'], // 호스트 우선순위 변경, 호스트 정보 노출
  'node:trace_events': ['createTracing'],
  'node:inspector': ['Session', 'open', 'close', 'url', 'waitForDebugger'], // 권한 모델이 이미 막지만 이중 방어
  'node:sqlite': ['DatabaseSync', 'StatementSync', 'Session', 'backup'], // 인메모리 DB는 힙 바깥 메모리라 감시자가 못 봄 (300MB 실측)
  'node:wasi': ['WASI'],
  'node:cluster': ['fork', 'setupPrimary', 'setupMaster'],
  'node:module': ['register', 'registerHooks'],
  'node:child_process': ['spawn', 'spawnSync', 'exec', 'execSync', 'execFile', 'execFileSync', 'fork'],
  // 새 컨텍스트(realm)를 만들면 봉인 전의 WebAssembly/SharedArrayBuffer를 다시 얻을 수 있다
  'node:vm': ['createContext', 'runInNewContext', 'runInContext', 'compileFunction', 'Script', 'SourceTextModule', 'SyntheticModule', 'measureMemory'],
});

export const PROCESS_DENY = Object.freeze([
  'kill', // process.kill(process.pid): 같은 샤드의 모든 셀을 죽임
  '_kill', // kill의 내부 원본 (실측: 샤드 종료)
  'reallyExit', // 프로세스 전체 종료 (실측: 샤드 종료)
  'execve', // 프로세스 이미지 교체
  '_rawDebug', // stderr에 직접 기록 → 셀별 로그 한도 우회 (실측: 1,303줄)
  '_debugProcess',
  '_debugEnd',
  '_startProfilerIdleNotifier',
  '_stopProfilerIdleNotifier',
  // POSIX 프로세스 신원 변경: 셀 하나가 샤드 전체의 uid/gid를 바꿀 수 있다 (워커에서 대부분 미지원이지만 이중 방어)
  'setuid', 'setgid', 'seteuid', 'setegid', 'setgroups', 'initgroups',
  'loadEnvFile',
  'dlopen',
  'binding',
  '_linkedBinding',
  'report', // 프로세스 보고서: 네이티브 스택, 로드된 라이브러리 등 호스트 정보
  'setSourceMapsEnabled',
]);

function denied(name) {
  return function () {
    throw Object.assign(new Error(`${name} is denied inside a lootless cell`), { code: 'ERR_ACCESS_DENIED' });
  };
}

function lock(obj, name, value) {
  try {
    Object.defineProperty(obj, name, { value, writable: false, configurable: false, enumerable: true });
  } catch (e) {
    // 봉인에 실패하면 셀을 시작하지 않는다 (fail closed)
    throw new Error(`[lootless] failed to seal ${name}: ${e.message}`);
  }
}

export function sealCell({ wasm = false } = {}) {
  // WebAssembly 메모리는 V8 힙 바깥이라 힙 상한에 걸리지 않는다 (1GB 할당 실측). 기본 비활성.
  if (!wasm) lock(globalThis, 'WebAssembly', undefined);
  for (const [mod, names] of Object.entries(DENY)) {
    let m;
    try {
      m = process.getBuiltinModule(mod);
    } catch {
      continue; // 워커에서 로드 자체가 불가능한 모듈 (예: trace_events) → 사용자 코드도 접근 불가
    }
    // 존재하는 속성만 봉인한다 (없는 이름을 새로 만들면 API 표면이 늘어난다; 미래에 생기면 표면 감사가 잡는다)
    for (const name of names) if (name in m) lock(m, name, denied(`${mod}.${name}`));
  }
  for (const name of PROCESS_DENY) {
    if (!(name in process)) continue;
    // report는 함수가 아니라 객체라서, 같은 모양의 봉인된 객체로 바꾼다
    const value = name === 'report'
      ? Object.freeze({ getReport: denied('process.report.getReport'), writeReport: denied('process.report.writeReport') })
      : denied(`process.${name}`);
    lock(process, name, value);
  }
  // process.title 쓰기: OS에 보이는 프로세스 이름 변경 (블랙박스 원칙 위반)
  lock(process, 'title', 'lootless-cell');
  // 공유 메모리는 셀에 필요 없다 (스레드 간 공유 수단 + 고해상도 타이머)
  lock(globalThis, 'SharedArrayBuffer', undefined);
  // 이미 만들어진 내장 ESM 네임스페이스도 봉인된 값으로 갱신
  process.getBuiltinModule('node:module').syncBuiltinESMExports();
}
