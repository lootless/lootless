<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/lootless/lootless/main/.github/assets/hero-dark.png">
    <img src="https://raw.githubusercontent.com/lootless/lootless/main/.github/assets/hero-light.png" alt="Lootless. Get breached. Lose nothing. A secure-by-default web framework and isolation layer for Node.js." width="100%">
  </picture>
</h1>

**A secure-by-default web framework and isolation layer for Node.js.** No npm dependencies (Node 22.19+ or 24+). The wasm tier ships a QuickJS engine built reproducibly from pinned sources ([`wasm/build.sh`](wasm/build.sh)); CI rebuilds it and fails if the committed binary differs.

The name: *loot* + *-less*. Instead of promising a wall that stops every attack, Lootless is designed so that code execution gained through a bug reaches as little as possible: no secrets, no network, and only the capability of the request it runs in. The goal and its limits are stated precisely below ([what isolation does not cover](docs/ISOLATION.md#what-isolation-does-not-cover)).

```bash
npm install lootless
```

Already running an app? [docs/ADOPTING.md](docs/ADOPTING.md) adds Lootless's protections to it without a rewrite, one step at a time: Shield in front, then `lootless-start` with a policy, then enforcement. [`examples/express-cjs`](examples/express-cjs) is an Express app that goes through every step, and [`examples/nextjs`](examples/nextjs) a Next.js app.

Lootless is written as ES modules, and CommonJS apps load it with `require()` like any other package (`const { createApp } = require('lootless')`; Node loads ES modules from `require()` itself, and no module of Lootless uses top-level await). It ships TypeScript declarations: route options infer `ctx.params`, `ctx.query`, and `ctx.body` from their schemas, and the user type comes from `authenticate`. TypeScript projects also need `@types/node`.

Releases are built by GitHub Actions with npm trusted publishing (no long-lived tokens) and provenance, and staged: each version goes live only after a maintainer approves it with 2FA. Verify with `npm audit signatures`.

> The safe way should be the easiest way. The dangerous way should require typing the word `unsafe`.

```js
import { createApp, html, s } from 'lootless';

const app = createApp({
  secret: process.env.LOOTLESS_SECRET,      // required, at least 32 bytes
  allowedHosts: ['example.com'],           // required in production
  authenticate: (ctx) => findUserBySession(ctx.cookies.getSigned('sid')),
});

app.get('/hello', { public: true, query: { name: s.string({ max: 50 }) } },
  (ctx) => html`<h1>Hello, ${ctx.query.name}</h1>`);   // auto-escaped

app.post('/posts', { body: { title: s.string({ max: 200 }) } },
  (ctx) => db.insert(ctx.user.id, ctx.body.title));  // authentication + CSRF + validation built in

await app.listen(3000);   // binds to 127.0.0.1 by default
```

## Principles

| Principle | In practice |
|---|---|
| **Deny by default** | Routes are *private* by default. Making one public requires `{ public: true }` |
| **Fail closed** | A missing or short secret, missing `allowedHosts`, or a **misspelled option** stops the server from starting |
| **Only validated input** | `ctx.query/body/params` contain only values that passed the schema. Raw input lives in `ctx.unsafe.*` |
| **Danger is named** | `unsafeRaw()`, `ctx.unsafe.rawBody`, `ctx.unsafe.setHeader()` |
| **Production by default** | Without `env`, the app runs in production mode |

Failing closed should cost one restart, not one per setting. `createApp`, each route, sandbox pools, and `lootless.policy.json` check everything before throwing, and the error (`ConfigError`, code `ERR_LOOTLESS_CONFIG`) lists every problem with a fix to copy:

```
[lootless] createApp: 3 problems (all of them; fix them together)
   1. unknown app option "cspmode" (typos in security config are fatal)
      fix: did you mean "cspMode"?
   2. `secret` is required outside development (>= 32 bytes, e.g. `openssl rand -base64 48`).
      fix: secret: process.env.APP_SECRET
           generate one: node -e "console.log(require('node:crypto').randomBytes(48).toString('base64url'))"
           on your own machine: run with NODE_ENV=development
   3. `allowedHosts` is required outside development (Host header / DNS rebinding protection).
      fix: allowedHosts: ['example.com']   (the names clients use to reach the app; add ':port' for a non-default port)
           on your own machine: run with NODE_ENV=development
```

`error.problems` holds the same list as `{ message, fix }` objects.

Refusals at run time (lockdown, egress, code generation) end the same way: a `fix:` line with what to change, in report mode too, and a `see:` link to the section of the docs that explains it.

## Attacks blocked by default

| Attack | Defense |
|---|---|
| **XSS** | Auto-escaping `html` templates with a tokenizer-based context check: interpolation is allowed only in text and quoted attribute values. `ctx.html()` rejects strings, and returning a raw string from a handler is an error. `javascript:`/`data:` URLs are neutralized. Interpolating into `<script>`/`<style>` bodies, `on*`/`style`/`srcdoc` attributes, tag or attribute names, or unquoted attributes throws. Per-request nonce CSP (`strict-dynamic`) |
| **CSRF** | On by default for state-changing methods. Fetch Metadata (`Sec-Fetch-Site`) check, `Origin` check, HMAC-signed double-submit token (`__Host-` cookie, SameSite=Strict) |
| **SQL injection** | `sql` tagged template. Values are always bound parameters, only scalars can be bound (no object/array expansion), and calling `sql(string)` is not possible. Identifiers only through `sql.ident()` with an allow-list. With mysql2, run queries with `execute(q.mysql, q.values)`: its `query()` substitutes values on the client |
| **SSRF** | Outbound connections are checked where the socket connects, after DNS: cloud metadata and link-local addresses are refused in any spelling, and an allow list refuses everything else ([Egress](docs/EGRESS.md)) |
| **Leaked secrets** | A response that contains one of the app's secrets (its key, secret-named environment variables, URL passwords, given values; raw or encoded, in the body or headers) is reported and the value redacted from logs; with `block: true`, unguessable ones are replaced with a 500 ([Secrets](docs/SECRETS.md)) |
| **Mass assignment** | Fields not in the schema → 400 |
| **Prototype pollution** | `__proto__`/`constructor`/`prototype` keys are dropped while parsing JSON |
| **HTTP parameter pollution** | Duplicate query keys → 400 (unless the schema is an array) |
| **Path traversal** | `..` (and `..;x`), `%2f`, `%5c`, `\`, null bytes, `//`, and `#` are rejected before routing. Static files block dotfiles, symlink escapes, Windows reserved names and ADS (`:`); SVG is not served |
| **Requests with two readings** | `Content-Length` together with `Transfer-Encoding`, or either in an unusual form → 400, also in a server of your own with a lenient parser. Headers that only a framework or a proxy sets (`x-middleware-*`, `x-original-url`, method overrides) are taken out before your handler runs |
| **Open redirect** | `ctx.redirect()` allows only relative paths or HTTPS hosts listed in `redirectHosts` |
| **Host header injection / DNS rebinding** | Hosts not in `allowedHosts` → 400 |
| **Clickjacking and friends** | `X-Frame-Options: DENY`, `frame-ancestors 'none'`, COOP/CORP, `nosniff`, `Referrer-Policy: no-referrer`, Permissions-Policy, HSTS over HTTPS |
| **Session theft and tampering** | Cookies default to HttpOnly, Secure, SameSite=Lax, `__Host-` prefix. Signed cookies use HMAC with per-purpose keys derived by HKDF |
| **DoS** | 100KB body limit, parameter count limit, 1000-character default string limit, global and per-route rate limits (an IPv6 client counted by its /64), header and request timeouts. Invalid limit values fail at startup instead of disabling the limit |
| **Information disclosure** | In production, 500 responses contain only a generic message and a requestId. Validation errors never echo a value (an unknown field is named). No `X-Powered-By` |
| **File uploads** | Opt-in per route (`upload: { types, maxFiles, maxFileBytes, maxFields }`). Strict linear parser with hard caps; malformed input is a 4xx, never a crash. The client Content-Type is ignored and the type comes from magic bytes against an allow-list (`text/plain` is any text, HTML included: serve it back as a download or as `text/plain`, never as HTML). Files get a server-generated id; the client file name is sanitized metadata only. Interpret file contents only in a transformer |
| **CORS** | Off by default (same-origin). `cors: { origins: [...] }` takes exact https origins only: no reflection, no patterns, and `*` cannot be combined with credentials. Allowed origins still need the CSRF token |
| **Method abuse** | TRACE and similar → 501, other wrong methods → 405 with `Allow` |

Security events (CSRF rejections, bad Host, refused paths, removed headers, rate limiting, open redirect attempts, authorization failures) are delivered to `onSecurityEvent`.

## API overview

### Route options
```js
app.get(path, {
  public: true,                        // omit to require authentication
  allow: (user, ctx) => user.isAdmin,  // authorization (must return true); runs before input validation, so check
                                       // ownership of a specific record in the handler or a broker op, not here
  params: { id: s.int({ min: 1 }) },   // omit to allow only [A-Za-z0-9._~-]{1,200}
  query:  { q: s.string() },
  body:   { ... },                     // POST/PUT/PATCH/DELETE only
  csrf: false,                         // turn off explicitly, only for bearer-token APIs or webhooks
  rateLimit: { max: 5, windowMs: 60_000 },
  bodyLimit: 1024,
}, handler);
```

Routes match in registration order, except that wildcard routes (`/files/*`, `app.static()`) are tried after all others. Without a `params` schema, a parameter, and each segment of a wildcard, is letters, digits, and `._~-` only; anything else is a 404. For other names, declare them: `params: { '*': s.array(s.string({ max: 100 })) }`.

### Handler return values
- `html\`...\`` → HTML response
- object/array → JSON response (`<`, `>`, `&` escaped)
- `undefined` → 204
- string → **error** (use `ctx.text()` explicitly)

### Schemas `s`
`s.string({min,max,pattern,trim})`, `s.number()`, `s.int()`, `s.boolean()`, `s.enum([...])`, `s.array(item,{max})`, `s.object(shape,{unknown:'reject'|'strip'})`, `s.email()`, `s.uuid()`, `.optional()`, `.default(v)`

Without a schema, `ctx.query` and `ctx.body` are empty, since they hold only validated input. In development (`env: 'development'`), reading a field of one logs, once per route, the schema to add, guessed from the request that arrived:

```
[lootless] POST /notes: ctx.body.title is undefined: the route has no body schema, and ctx.body holds only input that passed one
  fix: app.route('POST', '/notes', { body: { title: s.string(), done: s.boolean() } }, handler)
       or read ctx.unsafe.rawBody, unvalidated
```

Production and test keep plain empty objects.

### Passing data to a page
```js
html`${jsonScript('state', data)}
     <script nonce="${ctx.nonce}">const state = JSON.parse(document.getElementById('state').textContent)</script>`
```

## Lockdown: refuse the usual steps from a bug to code execution

Most remote code execution in Node apps passes through one of a few steps: a string becomes code (`eval`, `new Function`, reached through template injection, an unsafe deserializer, or a `constructor.constructor` chain), a polluted prototype feeds a gadget, code is loaded from a URL, or the app starts a process. Lootless refuses them in layers:

- **`lootless-start`** runs the app under Node's permission model and V8 flags, so Node and V8 refuse these steps, not JavaScript that an attacker could work around. **`lootless.policy.json`** lists what an app needs beyond that, each with a reason, in one file a reviewer reads. It also says when the Node it runs on has [known vulnerabilities](docs/LOCKDOWN.md#the-node-version-nodeadvisories), which no framework can make up for.
- **Templates and schemas** compile ahead of time (`lootless-build`), or in a sealed worker (`createTemplates`); packages that must generate code at run time get only recorded code (`lootless.codegen.lock`); templates users write use `renderString`, a language that cannot run code, and keep only allowed HTML tags.
- **`app.listen()`** freezes built-in prototypes and refuses code loaded from URLs or writable directories; `lockdown: { strict: true }` adds JavaScript refusals for processes not started by `lootless-start`.
- **`lootless-check`** finds these steps in your source, and in a pull request lists what a change to the policy widens.
- **`lootless-doctor`** says before the start whether Node, the machine, the policy, and the lock are fit to start with, and what each finding means.

```sh
npx lootless-start --learn app.js     # writes lootless.policy.proposed.json, to review
npx lootless-start app.js             # enforced
npx lootless-start --gate enforce app.js  # without a policy: requests with two readings get a 400 before any framework sees them
npx lootless-check src                # in CI
npx lootless-doctor app.js            # is it set up: Node's known vulnerabilities, the policy, the lock
```

[docs/LOCKDOWN.md](docs/LOCKDOWN.md) has every layer, the policy file, the compatibility table for 25 libraries, and what is not covered.

## Egress: where the app may connect

`app.listen()` checks outbound TCP and UDP connections where the socket connects, after DNS, whatever the client (`fetch`, `http.request`, axios, a database driver), in the main thread and in worker threads. Cloud metadata and link-local addresses are refused in any spelling; with `allow.egress` in the policy, every destination not listed is too. [docs/EGRESS.md](docs/EGRESS.md) has the allow list, cloud credentials from the instance, workers, and the limits (child processes, HTTP proxies).

## Secrets: tripwires on responses and logs

A response that contains one of the app's secrets (its key, secret-named environment variables, URL passwords, given values; raw or encoded; streamed bodies too) is reported, the app's log lines have them replaced with `[redacted]`, and with `block: true` a response carrying an unguessable one becomes a 500. [docs/SECRETS.md](docs/SECRETS.md).

## Isolation (experimental): limit what a breach can reach

Handlers run in a per-user or per-request sandbox instead of the main process: no secrets, no files beyond the handler code, and data only through narrow broker functions authorized by a signed, short-lived capability token. Three tiers, chosen per route: WebAssembly (QuickJS, per request, about 1.4ms), V8 isolates per user, and OS processes per user. In production, sandboxes run on a sandbox host without a network.

```js
import { createIsolation } from 'lootless/isolation';

const iso = createIsolation();
iso.broker.define('notes.list', { access: 'read', owner: (n) => n.ownerId },
  (cap) => db.notes.where({ ownerId: cap.sub }));                                   // scope comes from the signed token
const w = iso.wasm({ source: new URL('./handlers.wasm.js', import.meta.url) });

app.get('/notes', { isolate: { pool: w, handler: 'listNotes', ops: ['notes.list'] } });
```

[docs/ISOLATION.md](docs/ISOLATION.md) has the tiers, broker resources, permission checks, running code users write, the production setup, and [what isolation does not cover](docs/ISOLATION.md#what-isolation-does-not-cover); [docs/TIERS.md](docs/TIERS.md) how to choose a tier.

## Vault: encrypt fields per user

Declared fields are encrypted with a key per user, and the keys live in a separate key server, never in the app process or the database. A database dump or a leaked backup yields ciphertext; a takeover of the app opens values only at the key server's rate, and write-only fields not at all. [docs/VAULT.md](docs/VAULT.md).

## Shield: put Lootless in front of an existing app

A hardening reverse proxy for apps you cannot rewrite, in any language: it strips headers only proxies should set, rejects path tricks, prototype-pollution keys, request smuggling, and cross-site state-changing requests, and hides 5xx bodies on the way back. Declared routes take only what their schemas say (`routes`), without changing the app. `npx lootless-shield shield.json`. [docs/SHIELD.md](docs/SHIELD.md).

## Running

```bash
npm test          # 980 tests: security regressions, attack scenarios on the process and cell tiers, local and remote, API surface audit
npm run test:os   # Docker: attack suite against a network-less sandbox host (network and memory isolation)
npm run bench     # isolation performance
npm run bench:per-request   # per-request isolation: wasm vs cell vs process
sh wasm/build.sh  # rebuild the wasm engine (Docker); the hash must match src/isolation/wasm-engine.js
npm run example   # guestbook example → http://localhost:3000
npm run example:notes   # notes: sign-in, isolated API, broker.resource, Vault → http://localhost:3000
```

## Limitations

Moving an existing app? See [docs/MIGRATION.md](docs/MIGRATION.md) for every known friction point (tracking query parameters, CSP, templates, subdomain cookies, paths, Express middleware) and how to handle it.

- The rate limiter counts in memory, one limit per instance, unless it is given a shared store ([docs/RATE_LIMITS.md](docs/RATE_LIMITS.md)). The example session store is in memory too: several instances need a shared one.
- The cell tier shares a process per shard. V8 engine bugs and Spectre-class side channels are a documented residual risk; use the process tier for high-assurance routes.
- Vault cannot tell an attacker who controls the app process from the app: such an attacker opens values at the key server's rate limit until evicted. It never obtains keys.
- No external security audit yet.

## Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability.

## License

[Apache-2.0](LICENSE)
