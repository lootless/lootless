# Egress: where the app may connect

Server-side request forgery turns the app into a client the attacker steers: a URL from input (a webhook, an avatar or link preview, a PDF renderer) is pointed at the cloud metadata service, which hands out the machine's credentials, or at internal services. `app.listen()` checks the outbound TCP connections of the main thread, whatever the client (`fetch`, `http.request`, axios, `WebSocket`, a database driver), where the socket connects:

- Cloud metadata and link-local addresses are refused by default in production: `169.254.0.0/16`, `fe80::/10`, `100.100.100.200`, `fd00:ec2::254`, `fd00:ec2::23`, `fd20:ce::254`, `fd00:42::42`, `fd00:c1::a9fe:a9fe`, `168.63.129.16`, in any spelling (`2852039166`, `[::ffff:a9fe:a9fe]`, NAT64, 6to4).
- Names are checked after DNS resolution, on the address the socket actually connects to, so a name that resolves to a forbidden address is refused, including through DNS rebinding.
- The check is made again on the TCP socket's handle, with the address the connection goes to, so it does not depend on how the destination was written.
- It checks where input leads the app, not what hostile code does: a package that already runs in the app can answer a lookup of an allowed name with an address of its own. Isolate code you do not trust.
- With an allow list, everything not listed is refused. It goes in `lootless.policy.json`, each destination with a reason, so that a pull request that lets the app reach somewhere new changes that file (`lootless-check --since` lists it):

```json
"allow": {
  "egress": [
    { "to": "api.stripe.com", "reason": "payments" },
    { "to": "*.amazonaws.com:443", "reason": "S3 uploads" },
    { "to": "db.internal:5432", "reason": "the database" },
    { "to": "10.0.0.0/8", "reason": "internal services" }
  ]
}
```

Without `allow.egress` the app may connect anywhere but the addresses above; with `"egress": []`, nowhere. A `*.domain` entry does not reach loopback or private addresses (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `fc00::/7`): whoever controls a subdomain chooses where it resolves. An exact name (`db.internal`) or an IP or CIDR entry does. The policy is read whether or not the app runs under `lootless-start`. An app without a policy file can give the same list in code, `createApp({ egress: { allow: ['api.stripe.com', 'db.internal:5432'] } })`; with a policy file, that is refused with the entries to write in the policy instead.

A wide range (`0.0.0.0/0`) does not open metadata addresses; only naming the exact address does. If the app takes cloud credentials from the instance (an AWS, GCP, or Azure SDK with an instance or task role), allow the metadata service and keep the rest of the policy:

```json
"allow": { "egressMetadata": { "reason": "the AWS SDK takes credentials from the instance role" } }
```

With AWS, require IMDSv2 and a hop limit of 1: a GET-only SSRF cannot use it. Without a policy file: `createApp({ egress: { allowMetadata: true } })`.

A refused connection fails with `ERR_LOOTLESS_EGRESS`, and `onSecurityEvent` receives `egress_refused` with the request that made it. Reported instead of refused in development, off in test, `egress: false` to turn it off. `guardEgress()` does the same in a process without `app.listen()` (a custom server such as `https.createServer(app.handle)`, which should also call `lockdown()`). Tracing tools that wrap sockets must load before `listen()`.

UDP is checked the same way: `send()` and `connect()` of `dgram` sockets, with a name resolved once and the datagram sent to the address that was checked. Under `lootless-start` with a policy, the main thread is guarded from the app's first line too, whatever the framework, with the policy's destinations; the metadata addresses are then refused in development as well. The app's own `listen()` or `guardEgress()` may still set the mode and the logger, once. Worker threads have a `net` of their own: a worker created after the guard starts with it, with the same options, before its first line (eval workers too; the guard's entry goes in the worker's `NODE_OPTIONS`, so its `execArgv` is inherited as Node would); under `lootless-start` with a policy, a worker is guarded from its first line even if created before `listen()`. A worker keeps the guard it was given: its own `guardEgress()` or `listen()` does not change it. A worker with `env: SHARE_ENV` cannot be given the guard and is refused (pass an object). A worker's refusals go to its standard error, not to the app's logger or `onSecurityEvent`. This is a defense against requests that steer the app's own clients, not against code an attacker already runs in the app: such code can answer for a listed name (a `lookup` function of its own, `dns.setServers()`), or send data through a destination that is allowed. Not covered: without `lootless-start`, workers created before the guard, or from a `Worker` reference taken before it (`const { Worker } = require('node:worker_threads')` at load); child processes (a headless browser, curl, ImageMagick: run those in a sandbox without a network), and the destination behind an HTTP proxy (`NODE_USE_ENV_PROXY`, proxy agents), where only the proxy's address is checked. Unix sockets and named pipes are not network egress (nor checked: on Windows, a path such as `\\host\pipe\name` names another machine, so take none from input). [`test/egress.test.js`](../test/egress.test.js) covers the encodings, rebinding, allow lists, and these limits' edges; [`test/egress-policy.test.js`](../test/egress-policy.test.js) the policy, [`test/egress-udp.test.js`](../test/egress-udp.test.js) UDP, and [`test/egress-worker.test.js`](../test/egress-worker.test.js) workers. Node's own tests for `net`, `dgram`, the HTTP client, and workers run against the guard in CI ([`test/node-conformance`](../test/node-conformance/run.mjs)).
