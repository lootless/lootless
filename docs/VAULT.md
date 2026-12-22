# Vault: encrypt fields per user

Isolation limits what a compromised handler can reach. Vault covers data that leaves by another door: a database dump, a leaked backup, a stolen replica credential, an admin console. Declared fields are encrypted with a key per user (AES-256-GCM); user keys are stored wrapped by a deployment key (KEK) that never goes into the database. In production every key lives in a separate key server, never in the app process.

```sh
# the key server: its own process, ideally its own container and user
LOOTLESS_VAULT_KEYS="k1:<base64>" LOOTLESS_VAULT_INDEX_KEY="<base64>" LOOTLESS_VAULT_TOKEN="<base64>" npx lootless-keyd keyd.json
```

```json
{
  "socketPath": "/run/lootless/keyd.sock",
  "fields": { "users.email": { "index": true, "normalize": "email" }, "notes.text": { "pad": 64 } },
  "limits": { "usersPerMinute": 1000, "opsPerUserPerMinute": 1000, "indexPerMinute": 6000 }
}
```

```js
import { createVault } from 'lootless/vault';

const vault = createVault({
  remote: { socketPath: '/run/lootless/keyd.sock', token: process.env.VAULT_TOKEN },
  store: userKeyStore,                                    // get / create / replace / delete(user, wrapped) wrapped user keys (your DB); delete only if the key is still `wrapped`
});
const iso = createIsolation({ vault });

iso.broker.define('notes.get', { access: 'read', owner: (n) => n.owner, args: { id: s.uuid() } },
  async (cap, { id }, { vault }) => {                     // scoped to cap.sub
    const n = await db.get(sql`SELECT * FROM notes WHERE id = ${id} AND owner = ${cap.sub}`);
    return n && { ...n, text: await vault.open('notes.text', n.id, n.text) };
  });
```

| Incident | What the attacker gets |
|---|---|
| Database dump, leaked backup | Ciphertext and wrapped keys. Blind indexes reveal which rows share a value |
| A broker query that returns another user's rows | An error: the vault a broker op receives opens only its capability's user's values |
| A value copied into another row, column, or user (with write access to the database) | An error: each value is bound to its owner, field, and record id |
| A deleted user's data in old backups | `vault.forget(userId)` deletes the user's key, and the key server refuses every copy of it from then on, including copies cached by other app instances or restored from a backup. That refusal lasts while the key server runs (for up to a million keys, `limits.forgottenKeys`; past that `forget` fails); a restart clears it, so someone who controls the app and can bring the key server down (its memory per connection is bounded for this reason) could use an old copy again; for good, retire the KEK the backups were wrapped under (see key rotation) |
| Takeover of the app process, write-only fields | None of the values already stored: the app holds only the public key they are sealed to. While in control, the attacker sees new values as the app receives them |
| Takeover of the app process, other fields | No key: the app only asks the key server to seal or open values. While in control, the attacker can open values at the key server's rate: `usersPerMinute` distinct users (default 1,000), beyond which it refuses and raises `vault_rate_limited`. Access ends when the attacker is evicted |

- Set `usersPerMinute` to a little above your peak number of distinct users whose encrypted data is touched per minute. It bounds how fast a takeover can drain data; alert on `vault_rate_limited`.
- The key server and the app share a token (32 bytes). They prove it to each other on connect and encrypt everything after that under per-connection keys, so a process without the token can neither use the key server nor read or alter traffic, even if it sits on the socket path and relays. Unauthenticated connections get 2 seconds and 512 bytes, and at most 16 wait at once. Put the socket in a directory only the key server's user can write to. Generate keys and tokens with `generateVaultKey()`.
- `lootless-keyd` reads keys from the environment only and removes them from its environment at startup, so nothing it starts inherits them. On Linux the initial environment stays readable in `/proc/<pid>/environ` to the same user and root: run the key server as its own user.
- `lootless-keyd` runs under Node's permission model by itself: it may read Lootless's code, its config file, and its socket, write the socket, and start no process or thread; `eval`, `Function`, and native addons are refused. Once it listens, it gives the file permissions back too (Node 24.24 and later). On Linux and macOS it restarts itself in place, so it stays one process under the id you started; on Windows the key server is a child that ends with it.
- For development, keys can live in the app process: `createVault({ keys: [{ id: 'k1', key }], indexKey, fields, store, env: 'development' })` (add `signing` if you use write-only fields). In production this is refused unless you pass `unsafeLocal: true`.
- **Write-only fields** are for values the app collects but never needs to show again, such as card or national id numbers handled by a separate payment or back-office worker. The app seals them to a public key (HPKE, RFC 9180, checked against the RFC's test vectors); only a reader with the private key opens them, so a takeover of the app reads none of the values already stored. Each value also carries the key server's signature (Ed25519) over its owner, field, record id, and envelope, and the reader checks it before decrypting: someone with the public key and write access to the database cannot plant a value, or move one to another user or record. What a signature cannot stop:
  - While an attacker controls the app, it is the legitimate writer: it can get signatures for values of its choosing, including for records that do not exist yet, and plant them later with database access. Signatures carry the key server's signing time, so after an incident give the reader `distrust: [{ from, to }]` for the compromise window: values signed then are refused, and genuine values from other times still open, with no need to change the signing key. Unpredictable record ids (UUIDs) make values signed in advance much harder to use.
  - Someone with database access can write back an older genuine value of the same user, field, and record id (including a record id that was deleted and reused), set a value to `null`, or delete the row.
  - With keys in the app process (development, or `unsafeLocal`), the signing key is in the app too, and signatures protect nothing against a takeover.
  - Write-only writes need the key server (one signature per value) and count toward its per-user limit.

  Set `writeOnlyFields` on the key server to the write-only field names, so it signs nothing else. Do not also declare these fields in its `fields`. They are not covered by `forget()`: delete the rows.

  ```js
  // key server: LOOTLESS_VAULT_SIGNING_KEY="s1:las1.…" (generateSigningKeyPair() makes signingKey / verifyKey),
  //             config "writeOnlyFields": ["payments.card"]
  // app
  createVault({ remote, store, writeOnly: { recipients: { r1: process.env.SEALING_PUBLIC_KEY_R1 }, fields: { 'payments.card': { recipient: 'r1', pad: 32 } } } });
  // back-office worker, where the private key lives (generateSealingKeyPair() makes a pair)
  const reader = createSealedReader({
    keys: { r1: process.env.SEALING_PRIVATE_KEY_R1 },       // lsk1.…; the app gets only lpk1.…
    verifyKeys: { s1: process.env.KEYD_VERIFY_KEY_S1 },     // lav1.…
    // distrust: [{ from: new Date('2027-03-01T10:00Z'), to: new Date('2027-03-02T18:00Z') }],  after an incident
  });
  const card = reader.open('payments.card', row.id, row.owner, row.card);
  ```
- Seal values with a record id that already exists (generate ids, such as UUIDs, before inserting). Only declared fields can be sealed; `null` stays `null`, so it is visible.
- `pad` rounds the plaintext up to a multiple of that many bytes, so ciphertext length reveals only a bucket.
- Key rotation: put the new key first and keep the old ones (`keys: [{ id: 'k2', ... }, { id: 'k1', ... }]`). User keys are re-wrapped as they are used, or with `vault.rewrap(userId)`; remove the old key once none is left. Retiring a KEK also makes every backup of the wrapped keys taken before the rotation unreadable, which is how deletions become permanent in old backups: rotate on a schedule shorter than your backup retention.
- Blind indexes (`vault.index('users.email', email)`) allow equality lookups without storing the value. Declare them only where lookup is needed.
- Cost: about 57µs to seal or open a 200-byte value through the key server (about 60,000 operations per second over one connection); 5–7µs with keys in the app process.
