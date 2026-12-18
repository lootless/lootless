import { readdirSync } from 'node:fs';
import path from 'node:path';

/** Windows에서 node.exe 기동에 필요한 최소 변수만. 시크릿이 될 수 있는 값은 넣지 않는다. */
export function minimalEnv() {
  if (process.platform !== 'win32') return {};
  const env = {};
  for (const k of ['SystemRoot', 'SYSTEMROOT', 'windir']) if (process.env[k]) env[k] = process.env[k];
  return env;
}

/** 샌드박스 출력 정화: 제어문자(ANSI 이스케이프, CR, 줄 구분자) 제거 → 가짜 로그 줄·터미널 조작 방지 */
export function sanitizeLogText(text) {
  return text.replace(/[\x00-\x08\x0b-\x1f\x7f\u2028\u2029]/g, '');
}

const SECRET_FILES = [
  /^\.env(\..+)?$/i,
  /\.(pem|key|p12|pfx|jks|keystore|kdbx)$/i,
  /^id_(rsa|dsa|ecdsa|ed25519)$/i,
  /^\.(npmrc|netrc|pgpass)$/i,
  /^credentials(\.json)?$/i,
  /^secrets?\.(json|ya?ml|toml)$/i,
  /^service-account.*\.json$/i,
];
const NOT_SECRET = /^\.env\.(example|sample|template)$/i;
const SECRET_DIRS = new Set(['.git', '.ssh', '.aws', '.gnupg']);

/**
 * 샌드박스가 읽을 수 있는 디렉터리에 시크릿처럼 보이는 파일이 있으면 시작을 거부한다.
 * 권한 모델은 "디렉터리 단위"로 읽기를 허용하므로, 앱 루트에 .env가 있으면 샌드박스가 그대로 읽을 수 있다.
 */
export function assertNoSecretsReadable(dirs, { maxEntries = 20_000, maxDepth = 6 } = {}) {
  const found = [];
  let seen = 0;
  const walk = (dir, depth) => {
    if (depth > maxDepth || found.length >= 5 || seen > maxEntries) return;
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      if (++seen > maxEntries) return;
      const full = path.join(dir, e.name);
      if (e.isDirectory()) {
        if (SECRET_DIRS.has(e.name)) found.push(full);
        else if (e.name !== 'node_modules') walk(full, depth + 1);
      } else if (!NOT_SECRET.test(e.name) && SECRET_FILES.some((re) => re.test(e.name))) {
        found.push(full);
      }
      if (found.length >= 5) return;
    }
  };
  for (const d of dirs) walk(d, 0);
  if (found.length) {
    throw new Error(
      `[lootless] the sandbox would be able to read secret-looking files:\n  ${found.join('\n  ')}\n` +
        'Move them out of the handler directory, or point `module` at a directory that contains only handler code.',
    );
  }
}
