# Choosing an isolation tier

Isolation is chosen per route. Routes without `isolate` run in the main process like in any framework; most apps isolate the routes that touch user data or parse untrusted input.

## Short version

1. **Start with the wasm tier** (`iso.wasm()`). Its cost does not grow with the number of users, every request starts from a clean snapshot, and there is nothing inside to escape to.
2. **Use the cell tier** (`iso.cells()`) for handlers that need Node APIs or npm packages that need them. Pure-JS packages run in the wasm tier once bundled ([docs/ISOLATION.md](ISOLATION.md#isolation-experimental-limit-what-a-breach-can-reach)); they cost startup time and memory there, not time per request.
3. **Use the process tier** (`iso.pool()`) for a few high-assurance routes (payments, account settings) with modest traffic.
4. **Use a transformer** (`iso.transformer()`) to parse or render data written by other users (markdown, YAML, rich text, images): no capability, fresh sandbox per call. Give it `source` to run it on the wasm tier (pure-JS parsers, bundled: about 4ms per call for marked), or `module` for the cell tier (parsers that need Node, or large binary inputs: a new isolate per call, about 40ms). Its output is untrusted either way: sanitize HTML before showing it.

## What each tier costs

Measured on a Windows 11 development PC (Node 24); treat them as orders of magnitude.

| | wasm | cell | process |
|---|---|---|---|
| Memory | fixed, whatever the number of users: about 84MB per runner (2 runners by default) for a small file, measured after 480 requests that each filled 12MB; about 133MB with a 536KB bundle (each instance holds a copy of the loaded file's snapshot). Upper bound per runner: `instances` × (`memoryLimitMb` + the snapshot) plus about 50MB; measured peak with 8 instances each filling 50MB of a 60MB limit: 237MB | about 10MB per user with a live cell | about 38MB per user with a live process |
| Users with a live sandbox | none: each request runs from the snapshot and leaves nothing behind | users seen in the last `idleMs` (5 minutes by default) | users seen in the last `idleMs` (5 minutes by default) |
| Throughput, one sandbox per user | about 2,000 req/s (2 runners) | about 1,500 req/s | not measured separately |
| A new sandbox per request (`fresh`) | always | p50 about 5.5ms, about 170 req/s | p50 about 7ms, about 135 req/s |
| What runs inside | ECMAScript only: no imports, Node APIs, timers, or I/O | Node, with process-wide APIs sealed | Node, under the permission model |
| Compute speed | interpreter (QuickJS): much slower for heavy computation | V8 | V8 |

What this means at scale, for users active within five minutes:

| Active users | wasm | cell | process |
|---|---|---|---|
| 100 | ~130MB | ~1GB | ~3.8GB |
| 1,000 | ~130MB | ~10GB | not practical |
| 10,000 | ~130MB (add runners for throughput, not for users) | not practical without `fresh` | not practical |

Lower `idleMs` to trade memory for more sandbox startups, or use `fresh: true` on cell or process routes so nothing stays alive between requests. A cell that has answered keeps the buffers it is done with for a while (V8 collects them 5 to 30 seconds later): when the idle cells of a shard hold more than `shardExternalMemoryMb` together (default 512), those that hold more than an equal share are ended, idle longest first, until the rest is below it (`onEvent` gets `cells_evicted`). Their users get a new cell with their next request. What a handler keeps in global variables is a cache, not storage.

## What each tier protects against

This table assumes sandboxes run on the [sandbox host](ISOLATION.md#production-a-sandbox-host-without-a-network) (a container with no network, no secrets, and a read-only file system), which production requires unless you pass `unsafeLocal: true`. Locally, the Node permission model is one layer, not a boundary.

| An attacker who runs code in the sandbox, with no further bug, can | wasm | cell | process |
|---|---|---|---|
| read files, environment, secrets | no | no | no |
| reach other users' data through the broker | no | no | no |
| keep running into the user's later requests | no (every request starts from the snapshot) | yes, unless `fresh` | yes, unless `fresh` |
| hold the capability token | never | never | for the current request |

| With a bug in the sandbox itself, the attacker reaches | wasm | cell | process |
|---|---|---|---|
| a memory-safety bug in the engine inside | QuickJS: the request itself and the loaded file (memory is put back to the snapshot after every request) | — | — |
| an escape into the process that runs it | needs a QuickJS bug and a V8 bug: requests in flight on that runner | needs a V8 bug: requests in flight on that shard | needs a bug in Node (or in what Lootless seals): that user's process; the container and the seccomp launcher still hold |

## Moving a handler to the wasm tier

Wasm handlers are plain JavaScript in one file that defines `handlers`; the file is read as text and evaluated in the sandbox:

```js
// handlers.wasm.js
const handlers = {
  listNotes: (ctx) => ctx.broker.call('notes.list'),
  createNote: (ctx) => ctx.broker.call('notes.create', { title: ctx.body.title }),
};
```

- `ctx` has `user`, `params`, `query`, `body`, `files`, and `broker.call(op, args)`. Return JSON-serializable data.
- There is no `import`, `require`, `fetch`, `setTimeout`, file system, or crypto. Data comes from broker ops; anything that needs a secret or the network belongs in a broker op.
- Handlers that only shape data from the broker (filter, map, validate, compute totals) usually move unchanged. Handlers that call libraries for parsing or rendering fit the cell tier, or a transformer if they process other users' data.

A complete example with sign-in, an isolated API, `broker.resource()`, and Vault: [`examples/notes`](../examples/notes/app.js).
