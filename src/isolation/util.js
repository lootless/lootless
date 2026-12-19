import { readdirSync } from 'node:fs';
import path from 'node:path';

/** Only the minimal variables node.exe needs to start on Windows. Nothing that could be a secret. */
/** A status code reported by a sandbox, shard, or runner: untrusted, so only 400-599 is accepted (anything else crashed res.end). */
export function sandboxStatus(status) {
  return Number.isInteger(status) && status >= 400 && status <= 599 ? status : 500;
}

export function minimalEnv() {
  if (process.platform !== 'win32') return {};
  const env = {};
  for (const k of ['SystemRoot', 'SYSTEMROOT', 'windir']) if (process.env[k]) env[k] = process.env[k];
  return env;
}

/**
 * Sanitize sandbox output: strip control characters (C0 and C1, including 8-bit CSI; CR; line separators) and bidi
 * controls -> prevents fake log lines, terminal manipulation, and text that displays differently from what it is
 */
export function sanitizeLogText(text) {
  return text.replace(/[\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/g, '');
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
 * Refuse to start if a directory the sandbox can read contains a file that looks like a secret.
 * The permission model grants reads "per directory", so a .env in the app root would be readable by the sandbox as-is.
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
