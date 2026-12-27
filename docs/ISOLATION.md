# Isolation (experimental): limit what a breach can reach

Handlers run in a **per-user sandbox** instead of the main process:
- The environment is empty (no secrets), and only the allowed code directories are readable.
  A pool refuses to start if those directories hold a secret-looking file (`.env`, `*.pem`, `id_rsa`, `credentials`, `.ssh`, `.aws`, ...), following links (a real `node_modules` is checked one level down, not through every package). The scan stops after 20,000 entries or six levels down, and then the pool's `log` says which folders it did not finish: point the handler file at a folder that holds only handler code.
- Writing files, spawning processes, and creating workers are blocked.
- Data is reachable only through **narrow broker functions**, authorized by a signed, short-lived capability token.

```js
import { createIsolation } from 'lootless/isolation';

const iso = createIsolation();
iso.broker.define('notes.list', { access: 'read', owner: (n) => n.ownerId },       // every returned row must belong to cap.sub
  (cap) => db.notes.where({ ownerId: cap.sub }));                                   // scope comes from the signed token
const pool = iso.pool({ module: new URL('./handlers.js', import.meta.url) });

app.get('/notes', { isolate: { pool, handler: 'listNotes', ops: ['notes.list'] } });
```

There are three isolation tiers, chosen per route ([how to choose, and what each costs at scale](TIERS.md)):

| | `iso.wasm()` wasm tier | `iso.pool()` process tier | `iso.cells()` cell tier |
|---|---|---|---|
| Unit | a QuickJS runtime **per request**, restored from a snapshot of the loaded file, in a WebAssembly instance capped at 64MB, inside runner processes | one OS process per user | one V8 isolate per user, inside a shard process |
| What exists inside | ECMAScript built-ins and `ctx.broker` only, by construction | Node, restricted by the permission model | Node, restricted by sealing |
| Capability token inside the sandbox | never (not even in the runner process) | yes (per request, short-lived) | never (the app attaches it; the shard channel is encrypted) |
| State across requests | none | per user (unless `fresh`) | per user (unless `fresh`) |
| Per-request isolation cost (measured) | p50 1.4ms, ~2,000 req/s (2 runners) | p50 ~7ms, ~135 req/s | p50 ~5.5ms, ~170 req/s |
| Handlers | one JavaScript file, no Node APIs; pure-JS npm packages once bundled | any Node module | any Node module |
| Use for | most handlers: per-request isolation at low cost | payments, personal data | handlers that need Node or npm |

The wasm tier needs no deny list: Node APIs, timers, network, and module loading are absent, not sealed. A payload cannot persist (every request starts from the same snapshot, taken before any request ran), cannot steal a token (the app attaches it to broker calls), and is bounded in memory by the binary and in CPU by thread-CPU budgets. Engines run in runner processes (locally forked, or on the remote sandbox host with `remote`), so a CPU-bound payload never stalls the app. Its trade-offs: QuickJS is an interpreter, much slower than V8 for heavy computation, and handlers are one file of plain JavaScript (bundle npm packages into it, below).

```js
// handlers.wasm.js — read as text and run inside the sandbox; Node never imports it
const handlers = {
  listNotes: (ctx) => ctx.broker.call('notes.list'),
};
```

```js
const w = iso.wasm({ source: new URL('./handlers.wasm.js', import.meta.url) });
app.get('/notes', { isolate: { pool: w, handler: 'listNotes', ops: ['notes.list'] } });
```

When a handler throws, the error and its location (`handlers.wasm.js:12:5`) go to the pool's `log`, as do requests stopped at a limit (a 503) and `console.log` output from handlers; clients only see the status. The file is loaded once when each runner starts: a syntax error, a missing `handlers` object, or a route naming a handler the file does not define is logged then, and `await w.warm()` rejects with it. Sandbox output is untrusted, so it is stripped of control characters and capped (8KB per request, 64KB per minute per pool).

**npm packages.** Pure-JS packages (no Node built-ins, no native code) work once bundled into the handler file:

```sh
esbuild src/handlers.js --bundle --format=iife --global-name=handlers --platform=neutral --minify --sourcemap --outfile=handlers.wasm.js
```

`src/handlers.js` exports its handlers (`export const listNotes = ...`, or `export default { ... }`). With `--sourcemap`, error locations point into your original files.

Each runner loads the file once, when it starts, and snapshots the engine; every request starts from that snapshot, and the engine is put back to it as soon as the request ends. A library's size is therefore paid at startup and in memory, not per request. Measured per request: a small handler 0.3ms, marked (60KB) 0.5ms, zod (443KB) 1ms, marked + zod + date-fns (536KB) 1.2ms (without snapshots: 14ms, 32ms, 42ms). Runner startup: 105ms to 180ms. Every engine instance holds a copy of the snapshot, which includes 2MB of free heap so that ordinary requests do not grow memory (3.3MB for a small file, 8.4MB for the 536KB bundle), so a runner uses about `instances + 1` times that. Two consequences of loading once:

- Code at the top level of the file runs once per runner, and what it computes is shared by every request: random values drawn there are the same for all requests. Draw per-request values inside handlers (`Math.random` is reseeded for every request).
- `memoryLimitMb` covers what the file allocates while loading as well as what a request allocates.
- A request can have up to 63 broker calls waiting at once (the 64th throws): the program waits for requests on one call slot of the 64. In every tier, a request can make 50 broker calls in all by default (`capability: { maxUses }` in `createIsolation`).

Cells seal process-wide APIs (V8 flags and profilers, kill, nested workers, sqlite, and more); `node:ffi` and web storage are switched off by the flags of every sandbox. Sealing is a deny list, so an **API surface audit test** compares every API visible inside a cell with a reviewed snapshot. A Node upgrade that adds a new API fails the test until it is reviewed.

[`test/attack-suite.js`](../test/attack-suite.js) runs against an endpoint with a **deliberate RCE**. The attack code tries the following, and the suite verifies that every attempt fails:
- reading `.env`, writing a web shell, running commands
- forging a token to request another user's data
- planting a backdoor to capture other users' requests
- memory bombs, infinite loops, log injection
- second-order: a payload stored in a comment by one user runs while another user renders the feed

**The precise claim.** Code that runs in a sandbox (through a framework bug, a parser bug, or a dependency) can act only within the capability of the request being processed: the ops granted to that route, for the user that request belongs to, for a few seconds. It finds no secrets, no files beyond the handler code, and, with the OS layer, no network.

Tools that keep that capability small:
- **Broker ops declare `access` and `owner`.** GET routes can only be granted `read` ops (checked at startup). With `owner`, the broker refuses to return rows that belong to someone else, which catches IDOR bugs inside broker functions.
- **`fresh: true`** gives a route a disposable sandbox per request, so a payload cannot persist into the user's later requests.
- **`iso.transformer()`** interprets data written by *other* users (markdown, YAML, rich text, images) with no capability at all, in a fresh sandbox per call. With `source` it runs on the wasm tier, which fits parsers best: no Node APIs exist inside, every call starts from the loaded file's snapshot, and memory corruption in the parser stays in WebAssembly memory. Bundle a pure-JS parser into the file as for any wasm handler. Measured with marked on a 1KB document: 4ms per call, against 41ms on the cell tier (`module`), which starts a new isolate per call and remains the choice for parsers that need Node.

```js
app.get('/feed', { isolate: { pool, handler: 'renderFeed', ops: ['comments.list'], fresh: true } });

// render.wasm.js: `export const renderMarkdown = (ctx) => marked.parse(ctx.body)`, built with
// esbuild --bundle --format=iife --global-name=handlers --platform=neutral
const md = iso.transformer({ source: new URL('./render.wasm.js', import.meta.url), output: 'string', handlers: ['renderMarkdown'] });
const out = await md.run('renderMarkdown', comment.text, { label: `comment ${comment.id}` });   // no capability, no persistence
```

The output is whatever the parser made of someone else's data: an attacker decides it if the parser is compromised, and many parsers pass raw HTML through anyway (marked does). Treat it as untrusted: render markdown with raw HTML turned off, or run the result through an allow-list HTML sanitizer in a second, separate transformer call (one in the same sandbox as the parser falls with it), before `unsafeRaw()`; the default nonce CSP is the backstop for what slips through. Inputs must be JSON and are capped (`maxInputBytes`, 1MB by default); results lose own `__proto__` keys, and `output: 'string'` refuses anything but a string. A document that exhausts the CPU budget fails alone, and requests a runner can no longer answer in time are dropped instead of run, but the same malicious comment rendered on every page view costs that budget each time: render on write and store the result, or cache by content hash. Large binary inputs (images) suit the cell tier better. In production, local runners need `unsafeLocal` or the sandbox host (`remote`), as for every tier.

## Resources: broker ops without hand-written queries

Isolation moves authorization into broker functions, and a broker query missing `AND owner = ?` is still an IDOR. For the common case, a table whose rows belong to one user, let Lootless write the queries:

```js
import { s } from 'lootless';
import { createIsolation, dbAdapters } from 'lootless/isolation';
import { DatabaseSync } from 'node:sqlite';

iso.broker.resource('notes', {
  db: dbAdapters.sqlite(new DatabaseSync('app.db')),   // or dbAdapters.pg(pool), dbAdapters.mysql(pool) (mysql2: uses execute)
  owner: 'owner_id',                                    // the column holding the user id
  columns: { title: s.string({ max: 200 }), body: s.string({ max: 10_000 }).optional() },
  encrypted: ['body'],                                  // sealed with the user's Vault key (field "notes.body")
  list: { limit: 100, orderBy: 'created_at', desc: true },
  select: ['created_at'],                               // read-only columns to return
});
// defines notes.list, notes.get, notes.create, notes.update, notes.delete (pick with ops: [...])
```

- Every generated query carries the owner condition, bound to the capability's user. There is no way to write one without it.
- Only declared columns are selected or written: a `password_hash` in the same table is never returned, and the owner and id cannot be set by the caller. Ids are generated UUIDs.
- Values are always bound parameters; table and column names are checked once, at startup, and quoted for the dialect.
- Updates and deletes first read the row and check its owner in JavaScript, then write to that stored id. A database that compares more loosely than JavaScript (MySQL's default case- and accent-insensitive collations, trailing spaces, type coercion) therefore fails with an error instead of touching another user's row; reads are covered by the broker's `owner` check. Still give the owner and id columns an exact (binary) comparison.
- An update changes only the columns it is given; omitted columns keep their values, defaults included. Columns hold scalars only.

Write broker functions by hand for anything else (shared data, joins, aggregates).

## Checking permissions

`app.permissions()` returns `{ routes, unused }`: for every isolated route, the tier and each granted op with its access and scope, and flags risky grants: a reused sandbox that reads other users' data while holding write ops (a stored payload could act with the user's write access), ops that write shared data, custom session functions (two users must never share a session), routes granted more than five ops; and ops granted to no route. In development the report is printed when the server starts.

`lootless/testing` checks the rest in your test suite:

```js
import { asUser, checkCrossUser } from 'lootless/testing';

await asUser(iso, 'alice').call('notes.create', { title: 'hi' });          // call an op as a user, with a real capability

// seed data as one user, then read, change, and delete it as another; the owner's row must come back unchanged
assert.deepEqual((await checkCrossUser(iso, { resource: 'notes', sample: { title: 'private', body: 'diary' }, change: { title: 'other' } })).problems, []);

// hand-written ops: seed, then try each op as the other user; a result containing the marker is a leak,
// and verify() checks that the owner's data is intact afterwards
await checkCrossUser(iso, {
  seed: (owner, marker) => owner.call('orders.create', { note: marker }),
  attempts: [{ op: 'orders.get', args: (order) => ({ id: order.id }) }, { op: 'orders.cancel', args: (order) => ({ id: order.id }) }],
  verify: async (owner, order) => (await owner.call('orders.get', { id: order.id })).status === 'open' || 'cancelled by another user',
});
```

It also reports what it could not test: attempts the broker refused before the op ran (a typo in an op name, invalid args) and changes it had no way to read back.

## Running what users write: templates, plugins, scripts

Some apps run input on purpose: page or email templates that customers edit, automation scripts, formulas, plugins. Treat that input as code an attacker wrote, because sometimes it is. It never runs in the app's process:

- Not `ejs.render(input)`, `Handlebars.compile(input)`, `new Function(input)`, or `_.template(input)`: a template in a code-capable engine is a program, and one bug or one unblocked property path gives it the app's process. Under `lootless-start` and lockdown the main process refuses to compile it anyway (a template that was never recorded is not in `lootless.codegen.lock`).
- Not `vm`: Node's documentation says it is not a security mechanism, and code in a context reaches the app's objects through anything passed in. Not `vm2` either: it was discontinued in 2023 after repeated escapes.

Run it on the wasm tier instead. Nothing of Node exists there, every call starts from the same snapshot, and a call that loops or allocates too much fails alone.

| What users write | Where it runs | What it can reach |
|---|---|---|
| Templates | [`renderString`](LOCKDOWN.md#templates-users-write-renderstring): a language that cannot run code | the data's own values |
| Templates that must be ejs, Handlebars, or nunjucks, and scripts with no data access | `iso.transformer({ source })`, the engine bundled into the file | its input, nothing else |
| Plugins that read or change the user's data | `iso.wasm({ source })` on a route, with broker ops as the plugin's API | the ops the route grants, for the user of the request |

A template engine bundled into a transformer (`handlebars` here; ejs and nunjucks bundle from their browser builds, `node_modules/ejs/ejs.js` and `nunjucks/browser/nunjucks.js`, since their Node builds read files):

```js
// render-user.js, bundled with: esbuild render-user.js --bundle --format=iife --global-name=handlers --platform=neutral --minify --outfile=render-user.wasm.js
import Handlebars from 'handlebars/dist/handlebars.js';
const hb = Handlebars.create();
export const renderTemplate = (ctx) => hb.compile(ctx.body.template, { strict: true })(ctx.body.data);
```

```js
const userTemplates = iso.transformer({ source: new URL('./render-user.wasm.js', import.meta.url), output: 'string', handlers: ['renderTemplate'] });
const html = await userTemplates.run('renderTemplate', { template: page.template, data: { name: user.name } });
```

A script or a plugin is compiled inside the sandbox. A plugin's source comes from the app, through an op, not from the request:

```js
// plugins.wasm.js
// lootless-ignore eval: QuickJS's eval, inside the wasm sandbox
const compile = (params, source) => (0, eval)(`(function (${params}) {"use strict";\n${source}\n})`);
const handlers = {
  runScript: (ctx) => JSON.stringify(compile('input', ctx.body.script)(ctx.body.input)),
  runPlugin: async (ctx) => {
    const { source } = await ctx.broker.call('plugins.source', { name: ctx.body.plugin });
    return compile('api, input', source)({ notes: () => ctx.broker.call('notes.list') }, ctx.body.input);
  },
};
```

```js
iso.broker.define('plugins.source', { access: 'read', shared: true, args: { name: s.string({ max: 64 }) } }, (cap, { name }) => db.plugins.get(name));
const plugins = iso.wasm({ source: new URL('./plugins.wasm.js', import.meta.url) });
app.post('/plugins/run', { body: { plugin: s.string({ max: 64 }), input: s.string({ max: 1000 }) }, isolate: { pool: plugins, handler: 'runPlugin', ops: ['plugins.source', 'notes.list'], fresh: true } });
```

`eval` inside the sandbox is QuickJS's: the script it compiles finds what the handler file has, and no more. [`test/user-code.test.js`](../test/user-code.test.js) runs these examples.

- **The output is the user's.** Whatever comes back was decided by whoever wrote the template or script. A template's HTML can hold any markup its author wants. Show it on a page of its own origin, or sanitize it with an allow-list sanitizer, and keep the default nonce CSP, which refuses inline scripts the page did not mark. Check a script's result against a schema before using it.
- **Cost.** A transformer call that compiles and renders a small template costs about 0.7ms with ejs, 1.5ms with nunjucks, and 2.3ms with Handlebars (a 20-item loop; `renderString` takes 0.2ms). The same template rendered on every page view costs that each time, so render on write and store the result, or cache by the template's hash. A template that exhausts the CPU budget (`cpuMs`) fails with 503, alone.
- **Capability.** A plugin can do whatever its ops allow, for the user whose request it runs in. Grant read ops where you can, use `fresh: true` so it cannot wait for the user's later requests, and give it `owner` ops so that it cannot reach other users' rows.

## What isolation does not cover

- **Second-order payloads.** A payload stored in shared data (a comment, a message, an uploaded file) runs in the *victim's* sandbox with the *victim's* capability when the victim's handler processes it. It cannot reach other users, but it can use whatever the route grants. A read route holds only read ops, and on the sandbox host sandboxes cannot open sockets (not even loopback), so there is no channel out. (Folders any process of the container can write, such as `/dev/shm`, would be one: sandboxes may write no file, and `node:sqlite`, which Node lets past that, is off.) In a shared (non-fresh) sandbox, though, the payload can wait for the victim's later write requests and reuse them. The attack suite includes a control test that demonstrates exactly this. Use `fresh` or a transformer for any route that interprets other users' data.
- **The Node permission model is not a security boundary.** Node's documentation says it does not protect against malicious code. In Lootless it is one layer. The boundary is the container: a remote sandbox host with no network, no secrets, and a read-only filesystem. In production (any environment but `development` or `test`), local isolation in every tier, wasm runners included, refuses to start unless you pass `unsafeLocal: true`.
- **A wasm engine instance runs many requests in turn.** In-flight requests never share an instance, and an instance's memory is put back to the snapshot as soon as each request ends, so an earlier request leaves nothing behind in it. A QuickJS memory-safety bug exploited by one request sees only that request and the loaded file. An escape from QuickJS alone stays inside that instance's linear memory; other requests in flight run in other instances. Reaching the runner process takes a second bug, in V8's WebAssembly sandbox. Runners hold no tokens or secrets, but such a chain would see the requests in flight on that runner and could make broker calls for them; run runners on the remote sandbox host in production.
- **One native call can outlast the CPU budget.** `cpuMs` is checked by the QuickJS interpreter between steps, not inside one built-in call (`indexOf` over megabytes of repeated text). A runner that says nothing for about 3 seconds (more with a `cpuMs` above 100) is stopped and replaced: the requests in flight on it fail with 503, `onEvent` gets `wasm_runner_stalled`, and the session whose request held it is refused for a minute. Shorter calls that run past the budget add up: past a second in all (more with a `cpuMs` above 100), the session is refused as well (`wasm_limit`), and what it has waiting is not run. Until then that runner serves no one else, so rate-limit routes that run code of anonymous users, and give them a pool of their own.
- **The process tier seals what the permission model leaves open**: signals to other processes (`process.kill`), `node:sqlite` (which opens any file the user may, whatever the permission model says; it is also switched off by a flag), V8's flags (some name files to write), priorities, and process-wide APIs. That is a deny list in JavaScript, for code without a bug in Node or V8. On the sandbox host, the launcher below refuses signals to other processes in the kernel as well, and ends a sandbox with the host (without it, a sandbox in an endless loop outlives an app that was killed).
- **A sandbox talks to its parent over a pipe of Lootless's own**, not Node's IPC channel, on which a child can end its parent with one malformed line. A message is at most 16MB; one that is longer, malformed, or never finished ends that sandbox only (in the cell tier, its shard). A result longer than that is an error of its request.
- **Cells share a process.** The cell tier's sealing is a deny list, and the API surface audit catches new APIs, not V8 memory-safety bugs or process-level resources. Cells share their shard's file descriptors, so a cell has no function that takes or gives one: files are read by path, whole (`readFile`, `readFileSync`), and `fs.open`, `fs.openAsBlob`, streams on files, `http2`, and `tty` are refused. Behind that, the shard's channel is encrypted and authenticated and carries no capabilities; a cell that escapes and tampers with it can still crash its shard, failing the requests in flight there. They share the process's thread pool: `node:crypto` calls with a callback and all of `node:zlib`, streams included, therefore run on the cell's own thread, and Web Crypto runs one job of a cell at a time, of bounded size (PBKDF2 to 5 million iterations, RSA keys generated to 4096 bits and used to 8192, 131,072 derived bits). What a handler returns, and the arguments of a broker call, are made into JSON by its own cell; a result is at most about 12 MB of it. Between ports of its own, a cell or a process-tier sandbox can clone and transfer plain data, keys, and web objects (`Blob`, `File`, streams, `AbortSignal`), and no other object of Node's: the name of the class would lead to any of Node's internal modules. A cell held by one native call cannot be ended at once: its session is refused for `quarantineMs` (`cell_stuck`), and its shard ends when the other requests there are done. When cells of other users are late to end at the same time, at least as many users as the one in question has late cells, or when the thread pool is slow, the machine is slow rather than held, and a session is refused only if its cell is still there after 15 seconds. A user whose ended cells still hold two threads (four, when the cells had answered and are only slow to end) gets no new cell until one of them is gone (503). This is no limit on requests at the same time, and on a `fresh` route a refused session does not come back anyway: limit the rate of requests per user there. A cell that has answered and then does not respond for 3 seconds is ended too. A cell that sends calls without end is ended (`cell_flood`). Memory that no cell's own figures show (messages waiting in a port, `Blob`s) is seen only in the process: past `nativeMemoryMb` (default 512), or when the thread pool does not answer for 5 seconds, the shard is stopped (`shard_stalled`) and its sessions are split up as below. What cells can still learn of each other is how busy the process is and how much memory it uses, which two that cooperate can use to pass a little data; use the process tier where that matters. A cell that takes messages off that channel makes the shard deaf: a shard that does not answer the app for about 5 seconds is stopped (`shard_stalled`), and its sessions go to quarantine as after a crash. A shard that dies unexpectedly sends its sessions to randomly chosen quarantine shards (`quarantineShards`, default 4); each further crash clears the suspects that were elsewhere and scatters the rest again, so a user who keeps crashing shards soon runs alone and is refused for `quarantineMs` (default 15 minutes). Who was on a shard comes from the app's own records, not from the shard. Shards that die together (a sandbox host restart, the host running out of memory) count against no one. Each new account still gets one crash on a regular shard, so limit account creation. A V8 escape reaches every request in flight on that shard. Use the process tier for high-assurance routes.
- **The main process is not isolated.** The router, parsers, authentication, and brokers run with full privileges; only handler code is isolated. Authorization moves into broker functions; it does not disappear. Keep brokers small and declare `owner` on every op that returns per-user data.
- **Cost.** About 38MB per active user in the process tier, about 10MB in the cell tier. Isolate the routes that need it, not everything.

## Production: a sandbox host without a network

Node's permission model cannot block the network on Node 22 and 24 (on Node 26 it can, and every sandbox gives that permission back before the handler file loads; it remains a layer, not the boundary), and heap limits do not cover off-heap memory (`Buffer`). In production, sandboxes therefore run in a **separate container with no network**:

```js
// app container
iso.pool({ module, remote: '/run/lootless/host.sock' });   // or iso.cells({ ..., remote })
// sandbox host container (--network none, mem_limit, pids_limit)
startSandboxHost({ socketPath: '/run/lootless/host.sock', appDir: '/app/handlers' });
```

A container without a network still has a loopback interface, and the host's control socket is reachable by processes of the same user. The sandbox host therefore starts every sandbox through `lootless-nosocket` ([`deploy/sandbox/nosocket.c`](../deploy/sandbox/nosocket.c)), a seccomp launcher that makes `socket()` and `socketpair()` fail: sandboxes cannot listen, connect, or reach the host socket. System V and POSIX message queues, shared memory, and semaphores are refused with them, and so is the kernel's key store. It does not cover files: code that has escaped Node can write where the host's user may, such as `/dev/shm`, and leave something there for another sandbox. It also refuses signals to any other process, and reading another process's memory (`ptrace`, `process_vm_readv`): all sandboxes and the host run as the same user. It cannot refuse opening `/proc/<pid>/mem`, which gives the same to code that has escaped Node: keep the machine's `kernel.yama.ptrace_scope` at 1 or higher (the default of most distributions), which does. The Docker image in [`deploy/docker/Dockerfile`](../deploy/docker/Dockerfile) builds it, and the host refuses to start without it unless you pass `launcher: false` (development only). Keep `maxChildren` (default 128) below the container's `pids_limit`.

The recommended settings are in [`test/os/compose.yaml`](../test/os/compose.yaml). `npm run test:os` runs the attack suite in that setup and verifies that network access, sandbox-to-sandbox sockets, and memory bombs are contained.

For a whole deployment, [`deploy/docker/compose.yaml`](../deploy/docker/compose.yaml) is a template: the app started by `lootless-start` and allowed to write only its data directory, the sandbox host and the key server without a network, and every service with a read-only filesystem, no Linux capabilities, no privilege escalation, and a process limit, from an image whose code is owned by root and run by an unprivileged user.

A production app also checks its host when it starts listening and logs what would let a bug in Node itself take everything: running as root, code (the package or its `node_modules`) the process can write, so a web shell would run on the next start, an enabled inspector, no permission model, and a Node with [known vulnerabilities](LOCKDOWN.md#the-node-version-nodeadvisories). These are reported, not refused; `hostChecks: false` silences them, and `hostChecks()` returns them for your own health checks.

Every security claim above is backed by a test in [`test/`](../test/); the attack scenarios are in [`test/attack-suite.js`](../test/attack-suite.js).
