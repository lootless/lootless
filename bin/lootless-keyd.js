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
// Generate keys with: node -e "import('lootless/vault').then((m) => console.log(m.generateVaultKey()))"
import { readFileSync } from 'node:fs';
import { startKeyServer } from '../src/vault.js';
import { lockdown } from '../src/lockdown.js';

const file = process.argv[2];
if (!file || process.argv.length > 3) {
  process.stderr.write('usage: lootless-keyd <config.json>   (keys come from LOOTLESS_VAULT_KEYS, LOOTLESS_VAULT_INDEX_KEY, LOOTLESS_VAULT_TOKEN, LOOTLESS_VAULT_SIGNING_KEY)\n');
  process.exit(2);
}
const config = JSON.parse(readFileSync(file, 'utf8'));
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
for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, () => server.close().then(() => process.exit(0)));
