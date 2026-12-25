#!/usr/bin/env node
// Run the Vault key server. Run it as its own process, ideally in its own container, under a user the app does not
// run as: it is the only place keys exist.
//
//   LOOTLESS_VAULT_KEYS="k2:<base64>,k1:<base64>"   current key first; older ones only to open and re-wrap old keys
//   LOOTLESS_VAULT_INDEX_KEY="<base64>"             only if a field has "index": true
//   LOOTLESS_VAULT_TOKEN="<base64>"                 shared with the app (vault.remote.token)
//   LOOTLESS_VAULT_SIGNING_KEY="s1:las1.…"          only for write-only fields (generateSigningKeyPair())
//   npx lootless-keyd keyd.json
//
//   {
//     "socketPath": "/run/keyd/keyd.sock",
//     "fields": { "users.email": { "index": true, "normalize": "email" }, "notes.text": { "pad": 64 } },
//     "limits": { "usersPerMinute": 1000, "opsPerUserPerMinute": 1000, "indexPerMinute": 6000 },
//     "writeOnlyFields": ["payments.card"]           the only fields it signs write-only values for
//   }
//
// It runs under Node's permission model: it reads Lootless's code, this file, and its socket, writes the socket, and may
// not start processes or threads, load addons, or turn strings into code.
//
// Generate keys with: node -e "import('lootless/vault').then((m) => console.log(m.generateVaultKey()))"
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { nodeFlags, pathForms, dropPermissionOptions, withoutPermissions } from '../src/node-flags.js';
import { startKeyServer } from '../src/vault.js';
import { lockdown } from '../src/lockdown.js';

const file = process.argv[2];
if (!file || process.argv.length > 3) {
  process.stderr.write('usage: lootless-keyd <config.json>   (keys come from LOOTLESS_VAULT_KEYS, LOOTLESS_VAULT_INDEX_KEY, LOOTLESS_VAULT_TOKEN, LOOTLESS_VAULT_SIGNING_KEY)\n');
  process.exit(2);
}
const config = JSON.parse(readFileSync(file, 'utf8'));
// A permission model that is on may be the caller's, and wider: what counts is what this process may not do.
// Files: asked about one that nobody would name. Asked about none, or about the root folder, Node 22 says yes when some are allowed.
const elsewhere = path.join(path.parse(process.execPath).root, 'lootless-keyd-asks', 'about-any-file');
const held = () => process.permission && ['child', 'worker', 'addon'].every((p) => !process.permission.has(p)) && ['fs.read', 'fs.write'].every((p) => !process.permission.has(p, elsewhere));
if (!held()) {
  // started again, and still not held: options of the caller's that this program did not see
  if (process.env.LOOTLESS_KEYD_CHILD !== undefined) throw new Error('[lootless] keyd: could not be started with its permissions');
  await restart();
}

/** This program again, held to what a key server needs. Returns only in a process that is (never here). */
async function restart() {
  // a Unix socket is a file, in a folder that may be named through a link; a Windows pipe is not a file
  const socket = typeof config?.socketPath === 'string' && process.platform !== 'win32' ? path.resolve(config.socketPath) : null;
  const files = socket ? pathForms([path.dirname(socket)]).map((dir) => path.join(dir, path.basename(socket))) : [];
  const self = fileURLToPath(import.meta.url);
  const flags = nodeFlags({ read: [fileURLToPath(new URL('..', import.meta.url)), path.resolve(file)], write: files, net: true });
  const args = [...withoutPermissions(process.execArgv), ...flags, self, file];
  const env = { ...process.env, LOOTLESS_KEYD_CHILD: '1' };
  if (dropPermissionOptions(env)) process.stderr.write('[lootless] keyd: ignoring permission options in NODE_OPTIONS\n');
  // in place: the same process, so a supervisor's signals reach the key server, and no second one holds the keys
  if (process.platform !== 'win32') process.execve(process.execPath, [process.execPath, ...args], env);
  // Windows cannot: a child, which ends when this process does (its 'disconnect')
  const child = spawn(process.execPath, args, { env, stdio: ['inherit', 'inherit', 'inherit', 'ipc'], windowsHide: true });
  for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, () => {}); // the console sends Ctrl+C to both
  process.exit(await new Promise((resolve) => child.once('exit', (code) => resolve(code ?? 1))));
}
if (process.env.LOOTLESS_KEYD_CHILD === '1' && process.channel) process.on('disconnect', () => process.exit(0));

for (const k of ['keys', 'indexKey', 'token', 'signing']) {
  if (k in config) throw new Error(`[lootless] keyd: "${k}" must come from the environment, not the config file`);
}
const env = (name) => {
  const v = process.env[name];
  delete process.env[name]; // nothing this process starts later can inherit it
  return v;
};
const keys = (env('LOOTLESS_VAULT_KEYS') ?? '').split(',').filter(Boolean).map((pair) => {
  const i = pair.indexOf(':');
  if (i < 1) throw new Error('[lootless] keyd: LOOTLESS_VAULT_KEYS must be "id:base64,id:base64", current key first');
  return { id: pair.slice(0, i), key: pair.slice(i + 1) };
});
const indexKey = env('LOOTLESS_VAULT_INDEX_KEY');
const token = env('LOOTLESS_VAULT_TOKEN');
const signingPair = env('LOOTLESS_VAULT_SIGNING_KEY');
let signing;
if (signingPair) {
  const i = signingPair.indexOf(':');
  if (i < 1) throw new Error('[lootless] keyd: LOOTLESS_VAULT_SIGNING_KEY must be "id:las1.…"');
  signing = { id: signingPair.slice(0, i), key: signingPair.slice(i + 1) };
}

const server = await startKeyServer({ ...config, keys, indexKey, token, signing });
// The key server runs only its own code: refuse eval, prototype pollution, and late module loads (src/lockdown.js)
lockdown({ strict: true });
// started: no file is read or written from here on (Node 24.24 and later can give a permission back)
if (typeof process.permission?.drop === 'function') for (const p of ['fs.read', 'fs.write']) process.permission.drop(p);
for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, () => server.close().then(() => process.exit(0)));
