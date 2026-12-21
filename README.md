<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/lootless/lootless/main/.github/assets/hero-dark.png">
    <img src="https://raw.githubusercontent.com/lootless/lootless/main/.github/assets/hero-light.png" alt="Lootless. Get breached. Lose nothing. A secure-by-default web framework and isolation layer for Node.js." width="100%">
  </picture>
</h1>

**A secure-by-default web framework and isolation layer for Node.js.** No npm dependencies (Node 22.19+ or 24+). The wasm tier ships a QuickJS engine built reproducibly from pinned sources ([`wasm/build.sh`](wasm/build.sh)); CI rebuilds it and fails if the committed binary differs.

The name: *loot* + *-less*. Instead of promising a wall that stops every attack, Lootless is designed so that code execution gained through a bug reaches as little as possible: no secrets, no network, and only the capability of the request it runs in. The goal and its limits are stated precisely below ([what isolation does not cover](#what-isolation-does-not-cover)).

```bash
npm install lootless
```

Already running an app? [docs/ADOPTING.md](docs/ADOPTING.md) adds Lootless's protections to it without a rewrite, one step at a time: Shield in front, then `lootless-start` with a policy, then enforcement. [`examples/express-cjs`](examples/express-cjs) is an Express app that goes through every step.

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

Refusals at run time (lockdown, egress, code generation) end the same way: a `fix:` line with what to change, in report mode too, and a `see:` link to the section of this README that explains it.

## Attacks blocked by default

| Attack | Defense |
|---|---|
| **XSS** | Auto-escaping `html` templates with a tokenizer-based context check: interpolation is allowed only in text and quoted attribute values. `ctx.html()` rejects strings, and returning a raw string from a handler is an error. `javascript:`/`data:` URLs are neutralized. Interpolating into `<script>`/`<style>` bodies, `on*`/`style`/`srcdoc` attributes, tag or attribute names, or unquoted attributes throws. Per-request nonce CSP (`strict-dynamic`) |
| **CSRF** | On by default for state-changing methods. Fetch Metadata (`Sec-Fetch-Site`) check, `Origin` check, HMAC-signed double-submit token (`__Host-` cookie, SameSite=Strict) |
| **SQL injection** | `sql` tagged template. Values are always bound parameters, only scalars can be bound (no object/array expansion), and calling `sql(string)` is not possible. Identifiers only through `sql.ident()` with an allow-list. With mysql2, run queries with `execute(q.mysql, q.values)`: its `query()` substitutes values on the client |
| **SSRF** | Outbound connections are checked where the socket connects, after DNS: cloud metadata and link-local addresses are refused in any spelling, and an allow list refuses everything else ([Egress](#egress-where-the-app-may-connect)) |
| **Leaked secrets** | A response that contains one of the app's secrets (its key, secret-named environment variables, URL passwords, given values; raw or encoded, in the body or headers) is reported and the value redacted from logs; with `block: true`, unguessable ones are replaced with a 500 ([Secrets](#secrets-tripwires-on-responses-and-logs)) |
| **Mass assignment** | Fields not in the schema → 400 |
| **Prototype pollution** | `__proto__`/`constructor`/`prototype` keys are dropped while parsing JSON |
| **HTTP parameter pollution** | Duplicate query keys → 400 (unless the schema is an array) |
| **Path traversal** | `..`, `%2f`, `%5c`, `\`, null bytes, and `//` are rejected before routing. Static files block dotfiles, symlink escapes, Windows reserved names and ADS (`:`); SVG is not served |
| **Open redirect** | `ctx.redirect()` allows only relative paths or HTTPS hosts listed in `redirectHosts` |
| **Host header injection / DNS rebinding** | Hosts not in `allowedHosts` → 400 |
| **Clickjacking and friends** | `X-Frame-Options: DENY`, `frame-ancestors 'none'`, COOP/CORP, `nosniff`, `Referrer-Policy: no-referrer`, Permissions-Policy, HSTS over HTTPS |
| **Session theft and tampering** | Cookies default to HttpOnly, Secure, SameSite=Lax, `__Host-` prefix. Signed cookies use HMAC with per-purpose keys derived by HKDF |
| **DoS** | 100KB body limit, parameter count limit, 1000-character default string limit, global and per-route rate limits, header and request timeouts. Invalid limit values fail at startup instead of disabling the limit |
| **Information disclosure** | In production, 500 responses contain only a generic message and a requestId. Validation errors never echo input. No `X-Powered-By` |
| **File uploads** | Opt-in per route (`upload: { types, maxFiles, maxFileBytes, maxFields }`). Strict linear parser with hard caps; malformed input is a 4xx, never a crash. The client Content-Type is ignored and the type comes from magic bytes against an allow-list. Files get a server-generated id; the client file name is sanitized metadata only. Interpret file contents only in a transformer |
| **CORS** | Off by default (same-origin). `cors: { origins: [...] }` takes exact https origins only: no reflection, no patterns, and `*` cannot be combined with credentials. Allowed origins still need the CSRF token |
| **Method abuse** | TRACE and similar → 501, other wrong methods → 405 with `Allow` |

Security events (CSRF rejections, bad Host, rate limiting, open redirect attempts, authorization failures) are delivered to `onSecurityEvent`.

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

Routes match in registration order, except that wildcard routes (`/files/*`, `app.static()`) are tried after all others.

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

Most remote code execution in Node apps passes through one of a few steps: a string becomes code (`eval`, `new Function`, reached through template injection, an unsafe deserializer, or a `constructor.constructor` chain), a polluted prototype feeds a gadget, code is loaded from a URL, or the app starts a process. Lootless refuses them in two layers, and prefers the one enforced from below:

**`lootless-start`** runs the app under Node's permission model and V8 flags, so Node and V8 refuse these steps, not JavaScript that an attacker could work around: `eval` and `Function` (and their async and generator siblings), starting processes or workers, native addons, writing outside the directories you allow, reading outside the project, `process.binding`, `__proto__`, and SIGUSR1.

```sh
npx lootless-start --allow-write ./data app.js     # --allow-code-generation, --allow-child-process, ... when an app needs them
```

The project is the outermost folder above the app with a `package.json` and `node_modules` or a lockfile (a workspace root), never the home folder or a filesystem root; it is printed at startup, and `--root` sets it. A directory the app may write, it may read, and code is never loaded from it, from the app's first line. Permission options in `NODE_OPTIONS` are ignored, however they are written (quoted, or with `_`). After the preload, `module.registerHooks` and `module.register` are refused: a module hook can give any module any source, which is code from strings by another way. Loaders that need hooks (tsx, a coverage tool) run before it, from `NODE_OPTIONS="--import ..."`.

`lootless-start --learn app.js` (or the entry your tests start) runs the app without the permission model or the refusal of code from strings, and writes what it used to `lootless.policy.proposed.json`: each entry with a `TODO` reason and where it came from. Anything used after the app accepted its first connection is marked (a request may have chosen it, even from a queue or a stream event later on); only what it did while starting is not. A folder that holds the app's code, the project root, and its configuration files are never proposed as writable: they become notes. Nothing is applied. It is refused with `NODE_ENV=production` (in any case): learn from tests, not from traffic. Learning trusts the code it runs, since nothing is refused meanwhile: a package that wants to hide what it does can (through `process.binding`, or by writing to the report pipe as a worker without the preload could). Worker threads are learned too, child processes are not followed, and a worker with `env: SHARE_ENV` is noted but not observed.

### The policy file: `lootless.policy.json`

**`lootless.policy.json`** is where an app declares what it needs beyond that, each with a reason. Every protection stays on; the policy lists only exceptions, so a reviewer reads one file to see what the app may do, and a pull request that widens it changes that file. `lootless-start`, lockdown, egress, and `lootless-check` read it from the project root, and when it exists it is the only source of exceptions (`lootless-start` refuses its `--allow-*` options, `createApp` and `guardEgress` their egress destinations).

```json
{
  "version": 1,
  "allow": {
    "write":        [{ "path": "./data", "reason": "uploads and the SQLite file" }],
    "read":         [{ "path": "/etc/app/ca.pem", "reason": "the database's CA certificate" }],
    "addons":       [{ "package": "bcrypt", "reason": "password hashing" }],
    "codeGeneration": [{ "package": "ejs", "reason": "templates compiled at run time" }],
    "childProcess": { "reason": "image conversion with an external tool" },
    "worker":       { "reason": "CPU-heavy reports off the event loop" },
    "proto":        { "reason": "an old library reads __proto__" },
    "egress":       [{ "to": "api.stripe.com:443", "reason": "payments" }, { "to": "10.0.0.0/8:5432", "reason": "the database" }],
    "egressMetadata": { "reason": "the AWS SDK takes credentials from the instance role" }
  },
  "check": {
    "ignore": [{ "rule": "dynamic-load", "path": "src/i18n/**", "reason": "locales from a fixed list" }]
  }
}
```

The policy is read from the project root only. One in a folder between the app and the project root (a workspace package, an app below the repository's lockfile) stops the app instead of being ignored: move it next to the lockfile, or pass `--root`. Unknown keys, a missing reason, and paths that do not exist stop the app before it starts, naming the field. Paths are compared by their canonical names (case and Windows short names resolved). A write path may not hold code: the project root, `package.json`, `node_modules`, the entry file or a folder above it, a module file, or a package (a folder with a `package.json` or `node_modules`, up to four levels down); and no module loads from a folder the app may write. Native addons load only from the packages under `allow.addons`, from the app's first line: the package installed for the project (`node_modules/<name>`, or pnpm's store entry for it), not a copy bundled inside another package. `allow.worker` lets the app start worker threads (`createTemplates` needs it). Their code must be a file, as for other modules: a worker from a string (`eval: true`), from a `data:` or `http:` URL, or from a directory the app may write is refused from the app's first line. A worker runs under the same flags, so `execArgv` is refused: Node starts a worker given `execArgv` of its own (even `[]`) without the permission model and without the preload, by design, since `--allow-worker` trusts the code that creates workers. A worker's `env` is the one the app passes, with lootless-start's values put back, and it is always enforced.

### Templates compiled ahead of time: `lootless-build`

**Compile templates when the app is built: `lootless-build`.** A template engine generates code only to compile templates, and templates can be compiled before the app runs. Then no package needs code generation, and V8's refusal covers the whole process with no exception:

```sh
npx lootless-build views                     # views/*.ejs → views.compiled.cjs (ejs, pug, handlebars, nunjucks)
npx lootless-build views --check             # in CI: fails if a template changed without a rebuild
```

```js
const views = require('./views.compiled.cjs');
app.engine('ejs', views.express);            // Express: res.render('page', data) as before
views.render('emails/welcome', { name });    // or directly
```

The compiled module renders exactly what the engine renders: [`test/compat/build.test.js`](test/compat/build.test.js) compares the output of all four engines, with includes, layouts, and escaping, in a process that refuses code generation. ejs and pug templates render without the engine; handlebars and nunjucks use their runtimes, which generate no code, and the module exports `handlebars` and `env` for helpers and filters. `--options` passes compiler options (ejs `async`, `delimiter`; pug `pretty`). Schemas compile ahead of time the same way, with [Ajv's standalone code](https://ajv.js.org/standalone.html) and fastify's standalone validator and serializer compilers. Code generated from what an app is given at run time cannot be compiled ahead of time: fastify's router (`find-my-way`) builds functions from the routes, and better-sqlite3 builds row objects from a query's columns. For that, there is the policy:

### Code generation for named packages: `lootless.codegen.lock`

**Code generation for named packages, of recorded code only.** V8 keeps refusing `eval` and `Function` for the whole process. Each package under `allow.codeGeneration` gets, as its modules load, the `Function` of a separate realm, and that realm compiles a string only when its hash is in `lootless.codegen.lock`, next to the policy. A template engine, a schema compiler, or a router generates the same source from the same template, schema, or routes, so the app records what it generates and the lock pins it:

```sh
npx lootless-start --codegen record app.js    # run the app or its tests; what it generates is added to lootless.codegen.lock
npx lootless-start app.js                      # enforced: a source not in the lock is refused before it becomes code
```

A template injection in an allowed engine (`<%= process.env.SECRET %>`, `<%= this.constructor.constructor('return process')() %>`) is a template never recorded, so it is refused: [`test/compat/ssti.mjs`](test/compat/ssti.mjs) runs a set of payloads against ejs, and each one fails. Review a change to the lock like a change to code, since it lists what may run. The lock holds hashes; `--codegen record` also writes each source it records to `lootless.codegen.sources/<hash>.txt` (the package, the kind of function, its parameters and body, each line after `| `, the project root shown as `{{ROOT:...}}` and characters a reader would not see, such as control and bidi characters, as `{{U+XXXX}}`; a file holding them raw is not a source), as text, so that a reviewer reads what a hash allows. `lootless-check --since` lists the files of the hashes a change adds, and names any hash whose file is missing, does not hash to it, or names another package, and any changed source file that is not the source of a hash in the lock: a lock line without a readable source is one to refuse, or to record again. Any function the realm makes leads to the realm's `Function` (through `.constructor`), so code in another package that gets hold of one can compile a recorded source too: the lock, not who calls, is what decides. The lock also holds when the project moves: the project root inside a source (ejs puts the template's file name there) is replaced before hashing. The path separator is not, so record on the OS you deploy to. `--codegen report` allows unrecorded code and names it on stderr, to find what a test run missed; with `NODE_ENV=production`, `record` and `report` are refused, since what runs there must have been recorded and reviewed first. Lines on the record pipe count only with that run's key, which the app never sees. A template, schema, or route made at run time from input (user-written templates, per-tenant schemas) is never in the lock: that input is untrusted code, so run it in a separate isolate (`iso.transformer()`, below), not here.

Inside the realm, generated code sees that realm's globals, not Node's: there is no `process`, `require`, or `Buffer`, and `import()` is refused (in code that was not recorded, before it compiles: Node would reject it with an error of the main realm). The realm's global bindings cannot be replaced and its built-ins are frozen, and `Error.prepareStackTrace` gets call sites without their receivers. Lootless's own hooks and checks use built-ins and Node functions (`crypto.hash`, `fs.realpathSync`) captured at startup, so they do not change if another one does. Worker threads get the same preload (native addons only from `allow.addons`; code generation enforced). A package linked into `node_modules` from elsewhere (a workspace) does not get the realm, since Node loads it from where it really is: install it, or compile its templates ahead of time. This limits what recorded code can do, and what code that reached the realm anyway could do (under `--codegen report`), but the realm is not a sandbox. Objects the app passes in, such as a template's data and helpers, lead to the main realm's built-ins, and code that reached the realm could change those for the rest of the app. From a function of the app written in sloppy mode (CommonJS without `'use strict'`), it can also follow `.caller` to that function's arguments. The lock is what keeps such code out.

`eval` inside generated code is indirect: it sees globals, not the generated function's locals. Name the packages that call `Function`, which may be a dependency (fastify's router, `find-my-way`; pug's `promise`): under `lootless-start` the refusal names the package that called and the entry to add (V8's own message names neither), and its stack starts in that package. With such a policy and a recorded lock, every library in the table above works except lodash's `_.template`, which takes `Function` from `globalThis`; `allow.codeGenerationEverywhere` is the whole-process exception, for that. Objects made by generated code belong to the realm: a better-sqlite3 row is a plain object, but `row instanceof Object` is false, and a refusal is the realm's `EvalError`, so check `e.name`. On Node 22.19 to 22.22, a CommonJS module that `require()`s an ES module (Lootless itself, for one) fails to load while the realm is in use, because of a Node bug fixed in 22.23; `lootless-start` warns, and Node 22.23 or later, or 24, has no such limit.

### Templates compiled at run time: `createTemplates`

**Templates compiled at run time: `createTemplates`.** For a views folder without a build step, or templates that users write, the engine can run outside the app's process entirely. It runs in a worker, inside a sealed realm that has no Node and no object of the app:

```js
import { createTemplates } from 'lootless/templates';
const templates = createTemplates({ engine: 'ejs', views: './views' });   // ejs, pug, handlebars, nunjucks
app.engine('ejs', templates.express);                                    // Express: res.render as before
await templates.renderString(page.template, data);                       // a template a user wrote: no code (below)
```

The engine and its dependencies are loaded into the realm file by file, with Node's built-ins replaced by small shims. Templates read only the views folder, and one given as a string reads no file at all. There is no `process` (only a stand-in with an empty env), and no `require`, `Buffer`, timers, network, or `import()`. Once the engine has loaded, the realm's built-ins and global bindings are frozen, and so are the engine's exported functions and their prototypes (pug's runtime is inlined in each template rather than shared). RegExp's legacy statics (`RegExp.input`, `$1`), which hold the last match and so the previous render's data, are removed, as are `Atomics.waitAsync` (a timer), shared memory, and finalizers. Objects an engine keeps its own state in (its caches, handlebars' parser) are shared by the renders of one worker: a view that got code running could change them for later renders. Only strings cross: data goes in as JSON with dates kept, and the result comes out as a string. So a template injection, or a template an attacker wrote, reaches neither the app's objects nor Node, and the app's process still generates no code.

Engine templates come only from the views folder. A render that runs past `timeoutMs` (1000), or a worker that goes over `memoryMb` (64), fails that render alone, and the worker is replaced, though not for every way of allocating: code that grows an array of small values fast can reach V8's heap limit before Node stops the worker, and that ends the process. That is why a template a user wrote never runs in an engine here: `renderString` (below) bounds its memory inside its interpreter, and a user's template that must be ejs or pug goes to the wasm tier, whose memory is a fixed WebAssembly memory. Past `maxQueue` (256) renders waiting, a render fails at once. The worker itself is built as if a template could get out of its realm: it can turn no string into code, and its built-ins are frozen. [`test/templates.test.js`](test/templates.test.js) attacks a realm with `fs` in hand, and [`test/compat/templates.test.js`](test/compat/templates.test.js) runs ejs and pug payloads.

Each engine renders exactly what it renders in the app, with includes, layouts, and partials; the compat suite compares all four. With ejs, a render costs about 0.15ms more than in the app (0.2ms against 0.05ms for a page with two includes). The first render costs about 130ms, to start the worker and load the engine. Under `lootless-start`, declare `allow.worker`. Helpers and filters written as functions in the app do not reach the realm, and ejs async templates are not supported. The worker shares the process, so it is not a boundary against a bug in V8; for that, use `iso.transformer()` on the wasm tier.

### Templates users write: `renderString`

A template that a user writes (a shop's product page, an email, a notification) is written in a language that cannot run code. `templates.renderString(source, data)` renders a subset of [Liquid](https://shopify.github.io/liquid/), whatever the engine, and `createTemplates()` with no engine is enough for it:

```js
const userTemplates = createTemplates();
await userTemplates.renderString('<h1>{{ shop.name }}</h1>{% for p in products limit: 10 %}<p>{{ p.title | upcase }}: {{ p.price | times: 1.2 | round: 2 }}</p>{% endfor %}', data);
```

- **No code.** A template is parsed into a tree and interpreted: nothing is compiled, no value is ever called, and of the data only own properties of objects and the elements of arrays (plus `size`, `first`, `last`) are read. `constructor`, `__proto__`, and methods are not reachable, and a filter is one of a fixed list, so a name like `valueOf` is an error, not a lookup.
- **Every output is escaped**, and no filter turns that off (`escape` is accepted and does nothing more, so a template written for Liquid is not escaped twice). The template's own text is not escaped: it is the author's markup.
- **No files.** There is no `include`, `render`, or `layout`: a template reads nothing but its data.
- **Bounded.** `limits: { templateBytes: 65536, depth: 32, steps: 100000, outputBytes: 1048576 }`: the template's size, block nesting, the steps a render takes (outputs, conditions, loop iterations, filters, and each element of a list a filter goes through), and the length of any string a render builds, checked before a filter builds it. A render that runs past `timeoutMs` fails like any other.
- **Mistakes name the line:** an unknown tag or filter, an unclosed block, or a limit is an error with code `ERR_LOOTLESS_TEMPLATE` (`line 3: unknown filter "upcasee"`), to show the template's author.

The language: `{{ value | filter: arg }}`; `if`, `elsif`, `else`, `unless`, `case`/`when`; `for x in list` with `limit:`, `offset:`, `reversed`, `forloop`, and `else`; ranges `(1..5)`; `assign`; `capture`; `comment`; `raw`; whitespace control `{%- -%}`. Filters: `upcase`, `downcase`, `capitalize`, `strip`, `lstrip`, `rstrip`, `strip_newlines`, `append`, `prepend`, `replace`, `replace_first`, `remove`, `remove_first`, `truncate`, `truncatewords`, `split`, `url_encode`, `escape`, `default`, `size`, `date` (UTC; `%Y %m %d %e %H %I %M %S %p %B %b %A %a %j`), `plus`, `minus`, `times`, `divided_by`, `modulo`, `round`, `ceil`, `floor`, `abs`, `at_least`, `at_most`, `first`, `last`, `join`, `reverse`, `sort`, `uniq`, `compact`, `map`, `where`. Dates in the data arrive as ISO strings. A render of a page with a 20-item loop costs about 0.1ms in the worker; the first render about 30ms, to start it.

Liquid itself is the model, not LiquidJS: in 2026 alone LiquidJS published 18 advisories (among them code execution through a filter name, prototype reads past `ownPropertyOnly`, and filters that grow memory past its limit). Each of those classes is a test in [`test/user-templates.test.js`](test/user-templates.test.js). It still runs in the template worker, which can turn no string into code, so a bug in the interpreter would find nothing there either.

**What it makes is the author's.** A template's markup can still be anything its author writes, scripts included. Show pages that users write on an origin of their own (a subdomain without the app's cookies), or run the result through an allow-list HTML sanitizer, and keep the nonce CSP, which refuses scripts the page did not mark. For templates that must be written in ejs, pug, or Handlebars, which are programs, use the wasm tier ([below](#running-what-users-write-templates-plugins-scripts)).

### In the process: `app.listen()`

**`app.listen()`** locks the process down too, with what no ordinary library does at run time and V8's flag does not cover: nothing can be added to JavaScript's or Node's built-in prototypes (`Object.prototype`, `Array.prototype`, `Buffer`, `EventEmitter`, streams, `URL`, `Headers`, `Intl`, ...), so a polluting merge fails instead of planting a gadget; code is not loaded from `data:` or `http:` URLs, from a file URL with a query or hash (which re-runs a module), or from a directory `lootless-start` lets the app write; `Module.prototype._compile` does not compile strings; and a worker's code is a file, not a string, a `data:` or `http:` URL, or a file in such a directory. `vm` is not refused, since some libraries use it at run time (`lootless-check` finds it in your code), but where eval and `Function` are refused (under `lootless-start`, or strict), a context made with `vm` refuses them too: Node otherwise allows them in every new context, whatever V8's flag says. Overriding an inherited method on your own objects still works; replacing an existing member such as `toString` through pollution is not refused, and only breaks things. `lockdown: false` turns it off.

[`test/lockdown.test.js`](test/lockdown.test.js) attacks a deliberately vulnerable app (`new Function` on input, `eval`, a constructor chain, a naive deep merge, `import()` of input, `process.binding`): without protection every payload runs; under `lootless-start` with the default lockdown none does.

`lockdown: { strict: true }` adds the same refusals in JavaScript for processes not started by `lootless-start` (`eval` and `Function`, `Module.prototype._compile` on a string, late loads of `child_process`, `cluster`, `vm`, `worker_threads`, `inspector`, module hooks, `process.binding`, `process.dlopen` outside `node_modules`, `process.execve`, and the inspector), enforced in production and reported in development. It is a deny list: it needs updating as Node adds APIs (a surface audit, [`test/lockdown-surface.test.js`](test/lockdown-surface.test.js), fails when the Node in CI exposes one that was not reviewed), and code that already runs can use references taken before it (a library holding its own `Function`, such as lodash's `_.template`). Shield and the key server run strict, since they run only Lootless code.

Code generation is what conflicts with libraries. Measured with 26 common libraries and TypeScript, in CI on every change ([`test/compat`](test/compat)):

| Library | Default lockdown | `strict: true` | `lootless-start` |
|---|---|---|---|
| express, zod, joi, lodash, axios, jsonwebtoken, pino, winston, pg, mysql2, mongoose, knex, graphql, socket.io, nodemailer, dayjs, uuid | works | works | works (`_.template`: needs `--allow-code-generation`) |
| bcrypt | works | works | works with `--allow-addons` |
| ejs, handlebars, pug, ajv, fastify | works | compile templates and schemas, and call fastify's `ready()`, before `listen()` | templates compiled ahead of time work (`lootless-build`), as do Ajv standalone schemas; otherwise `allow.codeGeneration` with a lock (V8 refuses from the first line, so ejs and pug do not even load); fastify's router needs the policy |
| nunjucks, better-sqlite3 (builds row objects with `Function`; `node:sqlite` does not) | works | refused | nunjucks: works compiled ahead of time (`lootless-build`); better-sqlite3: `allow.codeGeneration` with a lock (and `allow.addons`) |
| TypeScript | works (tsx) | works (tsx) | works with Node's own type stripping (`lootless-start app.ts`); tsx writes a cache, so it does not start |

The default lockdown conflicts with none of them. Whatever the layer, this makes it much harder to turn a bug into code execution; it is not a sandbox. Memory corruption (in V8, Node, or a native addon) is out of reach of anything inside the process, and neither layer covers the network (egress, below, does). Isolation and Vault limit what such a bug can take.

### Before deploying: `lootless-check`

The runtime layers refuse these steps when they happen; `lootless-check` finds them in your source, where the fix belongs, and fails CI until each is fixed or marked as reviewed:

```sh
npx lootless-check src            # exit 1 on findings, 2 on files it could not read; --json for tooling
```

| Rule | Finds |
|---|---|
| `eval`, `function-constructor`, `module-compile` | `eval` (called, `(0, eval)(...)`, `globalThis.eval`, or passed around), `Function(...)`, `.constructor.constructor(...)`, `._compile(...)` |
| `vm` | `vm.runInNewContext`, `new vm.Script`, ... (not a security boundary) |
| `shell-injection`, `shell-option` | `exec`/`execSync` of anything but a literal (also as `cp['exec']`, `require('child_process').exec`, or renamed on import); `shell: true` |
| `sql-concat` | `.query(`, `.execute(`, `.exec(`, `.prepare(`, `whereRaw(`, `$queryRawUnsafe(`, ... with a template (other than the `sql` or `Prisma.sql` tag) or `+` with a value |
| `unsafe-raw` | `unsafeRaw()` of a value that is not a literal |
| `dynamic-load` | `import()` or `require()` of a value that is not a literal |
| `lodash-template` | `_.template()`, which compiles with its own `Function` and so escapes the runtime refusals |

In a pull request, `--since <ref>` checks the change against where it started (the merge base of `<ref>` and `HEAD`). It reports only the findings the change brings in: in a line it changed, in the arguments of a call it changed (`exec(\n  cmd)` when only `cmd` changed), through an import it changed (`execFile as run` becoming `exec as run`), after a removed `lootless-ignore` comment, or in a file git does not track. A moved file counts as new code, and a file the change touched is scanned even where the walk skips (a dot-folder, `dist`, a file over 2MB). It reads the diff as text whatever `.gitattributes` says, and a path that is a link is refused (exit 2), not skipped. The others are counted, so an app with old findings can fail on new ones while it fixes the rest. It also compares `lootless.policy.json` and `lootless.codegen.lock` with the merge base, for the project of every path given: removing the policy file, or turning a path it names into a link, counts as widening. It lists what the change allows that was not allowed before (a folder it may write, a package that may generate code, a switch turned on, a rule `lootless-check` no longer reports), new recorded code by package, and what it narrows:

```sh
npx lootless-check --since origin/main src                   # add --markdown >> "$GITHUB_STEP_SUMMARY" for the PR's summary
```

Widening is often right, so it is reported, not failed, unless `--fail-on-widening` is given. [docs/ADOPTING.md](docs/ADOPTING.md#keep-widening-reviewed) has a CI recipe that sends these files to a reviewer.

It reads tokens (comments and strings are skipped, code inside `${}` is code) and follows names imported from `vm`, `child_process`, and lodash; it does not follow types or values across files, so an options object built elsewhere (`spawn(cmd, args, opts)`) is not inspected. A finding is something to review, not proof of a bug. A reviewed line is marked `// lootless-ignore <rule>: <reason>` on it or the line above. Walking directories, it skips `node_modules`, build output (`dist`, `build`, `coverage`, `out`), symbolic links, and files over 2MB; it is linear in file size. Lootless runs it on itself in CI.

## Egress: where the app may connect

Server-side request forgery turns the app into a client the attacker steers: a URL from input (a webhook, an avatar or link preview, a PDF renderer) is pointed at the cloud metadata service, which hands out the machine's credentials, or at internal services. `app.listen()` checks the outbound TCP connections of the main thread, whatever the client (`fetch`, `http.request`, axios, `WebSocket`, a database driver), where the socket connects:

- Cloud metadata and link-local addresses are refused by default in production: `169.254.0.0/16`, `fe80::/10`, `100.100.100.200`, `fd00:ec2::254`, `fd00:ec2::23`, `168.63.129.16`, in any spelling (`2852039166`, `[::ffff:a9fe:a9fe]`, NAT64, 6to4).
- Names are checked after DNS resolution, on the address the socket actually connects to, so a name that resolves to a forbidden address is refused, including through DNS rebinding.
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

UDP is checked the same way: `send()` and `connect()` of `dgram` sockets, with a name resolved once and the datagram sent to the address that was checked. Worker threads have a `net` of their own: a worker created after the guard starts with it, with the same options, before its first line (eval workers too; the guard's entry goes in the worker's `NODE_OPTIONS`, so its `execArgv` is inherited as Node would); under `lootless-start` with a policy, a worker is guarded from its first line even if created before `listen()`. A worker keeps the guard it was given: its own `guardEgress()` or `listen()` does not change it. A worker with `env: SHARE_ENV` cannot be given the guard and is refused (pass an object). A worker's refusals go to its standard error, not to the app's logger or `onSecurityEvent`. Not covered: without `lootless-start`, workers created before the guard, or from a `Worker` reference taken before it (`const { Worker } = require('node:worker_threads')` at load); child processes (a headless browser, curl, ImageMagick: run those in a sandbox without a network), and the destination behind an HTTP proxy (`NODE_USE_ENV_PROXY`, proxy agents), where only the proxy's address is checked. Unix sockets and named pipes are not network egress. [`test/egress.test.js`](test/egress.test.js) covers the encodings, rebinding, allow lists, and these limits' edges; [`test/egress-policy.test.js`](test/egress-policy.test.js) the policy, [`test/egress-udp.test.js`](test/egress-udp.test.js) UDP, and [`test/egress-worker.test.js`](test/egress-worker.test.js) workers. Node's own tests for `net`, `dgram`, the HTTP client, and workers run against the guard in CI ([`test/node-conformance`](test/node-conformance/run.mjs)).

## Secrets: tripwires on responses and logs

Most leaks of configuration end in a response or a log line: an error page with the environment, a debug endpoint left on, an injection that dumps `process.env`, a template that renders a config object. The app knows its secrets: its own key, environment variables named like secrets (`*PASSWORD*`, `*SECRET*`, `*TOKEN*`, `*_KEY`, ...; values of 16 characters or more; not names that say public, such as `*_PUBLISHABLE_KEY` or `*_SITE_KEY`), the password inside any URL-shaped variable (`DATABASE_URL`, `REDIS_URL`), and any it is given.

- A response whose body or headers contain one, raw or as `ctx.json()` and `html` escape it, base64 (at any offset in a larger blob), hex, URL- or JSON-escaped, is reported: `onSecurityEvent` receives `secret_leak` with the secret's name (never its value, and the request URL redacted).
- The app's log lines have them replaced with `[redacted]`: strings, errors (message, stack, string properties, causes), plain objects and arrays (a copy, six levels deep and 10,000 values at most for one log call, errors inside included; past that a value is logged as `[not inspected]`, not as it was; about 0.6µs for a request log object), and the classes that usually carry one: a `URL` or `URLSearchParams` with a secret becomes its redacted text, and `Map`, `Set`, and boxed strings are copied. Other class instances (a `Buffer`, a `Date`, the app's own) are passed as they are.
- With `block: true`, a response that carries a secret nobody can guess (the app's key, or `values`) is replaced with a bare 500, and the headers that carried it are dropped. Environment values are only reported, never blocked: blocking on a value that can be guessed turns any page that echoes input into an oracle (send candidates, watch for the 500), and blocking on names that look secret would break pages that show public keys.

```js
createApp({ secrets: { values: [webhookSigningSecret], block: true } });   // env: false skips the environment
```

On by default outside test (also for an app run in its own server with `createServer(app.handle)`, from its first request); `secrets: false` turns it off. Checking costs microseconds for ordinary responses; for large bodies it grows with the number of secrets (a 286KB body: about 0.3ms with a few, 3ms with 30). It is a tripwire for the plain leak, not a boundary: code an attacker already runs can encode or split a value, and streamed responses (static files) and Shield are not checked.

## Isolation (experimental): limit what a breach can reach

Handlers run in a **per-user sandbox** instead of the main process:
- The environment is empty (no secrets), and only the allowed code directories are readable.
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

There are three isolation tiers, chosen per route ([how to choose, and what each costs at scale](docs/TIERS.md)):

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
- A request can make up to 63 broker calls (the 64th fails): the program waits for requests on one call slot of the 64.

Cells seal process-wide APIs (V8 flags, kill, nested workers, sqlite, and more). Sealing is a deny list, so an **API surface audit test** compares every API visible inside a cell with a reviewed snapshot. A Node upgrade that adds a new API fails the test until it is reviewed.

[`test/attack-suite.js`](test/attack-suite.js) runs against an endpoint with a **deliberate RCE**. The attack code tries the following, and the suite verifies that every attempt fails:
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

### Resources: broker ops without hand-written queries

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

### Checking permissions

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

### Running what users write: templates, plugins, scripts

Some apps run input on purpose: page or email templates that customers edit, automation scripts, formulas, plugins. Treat that input as code an attacker wrote, because sometimes it is. It never runs in the app's process:

- Not `ejs.render(input)`, `Handlebars.compile(input)`, `new Function(input)`, or `_.template(input)`: a template in a code-capable engine is a program, and one bug or one unblocked property path gives it the app's process. Under `lootless-start` and lockdown the main process refuses to compile it anyway (a template that was never recorded is not in `lootless.codegen.lock`).
- Not `vm`: Node's documentation says it is not a security mechanism, and code in a context reaches the app's objects through anything passed in. Not `vm2` either: it was discontinued in 2023 after repeated escapes.

Run it on the wasm tier instead. Nothing of Node exists there, every call starts from the same snapshot, and a call that loops or allocates too much fails alone.

| What users write | Where it runs | What it can reach |
|---|---|---|
| Templates | [`renderString`](#templates-users-write-renderstring): a language that cannot run code | the data's own values |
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

`eval` inside the sandbox is QuickJS's: the script it compiles finds what the handler file has, and no more. [`test/user-code.test.js`](test/user-code.test.js) runs these examples.

- **The output is the user's.** Whatever comes back was decided by whoever wrote the template or script. A template's HTML can hold any markup its author wants. Show it on a page of its own origin, or sanitize it with an allow-list sanitizer, and keep the default nonce CSP, which refuses inline scripts the page did not mark. Check a script's result against a schema before using it.
- **Cost.** A transformer call that compiles and renders a small template costs about 0.7ms with ejs, 1.5ms with nunjucks, and 2.3ms with Handlebars (a 20-item loop; `renderString` takes 0.1ms). The same template rendered on every page view costs that each time, so render on write and store the result, or cache by the template's hash. A template that exhausts the CPU budget (`cpuMs`) fails with 503, alone.
- **Capability.** A plugin can do whatever its ops allow, for the user whose request it runs in. Grant read ops where you can, use `fresh: true` so it cannot wait for the user's later requests, and give it `owner` ops so that it cannot reach other users' rows.

### What isolation does not cover

- **Second-order payloads.** A payload stored in shared data (a comment, a message, an uploaded file) runs in the *victim's* sandbox with the *victim's* capability when the victim's handler processes it. It cannot reach other users, but it can use whatever the route grants. A read route holds only read ops, and on the sandbox host sandboxes cannot open sockets (not even loopback), so there is no channel out. In a shared (non-fresh) sandbox, though, the payload can wait for the victim's later write requests and reuse them. The attack suite includes a control test that demonstrates exactly this. Use `fresh` or a transformer for any route that interprets other users' data.
- **The Node permission model is not a security boundary.** Node's documentation says it does not protect against malicious code. In Lootless it is one layer. The boundary is the container: a remote sandbox host with no network, no secrets, and a read-only filesystem. In production (any environment but `development` or `test`), local isolation in every tier, wasm runners included, refuses to start unless you pass `unsafeLocal: true`.
- **A wasm engine instance runs many requests in turn.** In-flight requests never share an instance, and an instance's memory is put back to the snapshot as soon as each request ends, so an earlier request leaves nothing behind in it. A QuickJS memory-safety bug exploited by one request sees only that request and the loaded file. An escape from QuickJS alone stays inside that instance's linear memory; other requests in flight run in other instances. Reaching the runner process takes a second bug, in V8's WebAssembly sandbox. Runners hold no tokens or secrets, but such a chain would see the requests in flight on that runner and could make broker calls for them; run runners on the remote sandbox host in production.
- **Cells share a process.** The cell tier's sealing is a deny list, and the API surface audit catches new APIs, not V8 memory-safety bugs or process-level resources. Cells share their shard's file descriptors, so the shard's IPC channel is encrypted and authenticated and carries no capabilities; a cell that tampers with it can still crash its shard, failing the requests in flight there. A shard that dies unexpectedly sends its sessions to randomly chosen quarantine shards (`quarantineShards`, default 4); each further crash clears the suspects that were elsewhere and scatters the rest again, so a user who keeps crashing shards soon runs alone and is refused for `quarantineMs` (default 15 minutes). Who was on a shard comes from the app's own records, not from the shard. Shards that die together (a sandbox host restart, the host running out of memory) count against no one. Each new account still gets one crash on a regular shard, so limit account creation. A V8 escape reaches every request in flight on that shard. Use the process tier for high-assurance routes.
- **The main process is not isolated.** The router, parsers, authentication, and brokers run with full privileges; only handler code is isolated. Authorization moves into broker functions; it does not disappear. Keep brokers small and declare `owner` on every op that returns per-user data.
- **Cost.** About 38MB per active user in the process tier, about 10MB in the cell tier. Isolate the routes that need it, not everything.

### Production: a sandbox host without a network

The Node permission model cannot block the network, and heap limits do not cover off-heap memory (`Buffer`). In production, sandboxes therefore run in a **separate container with no network**:

```js
// app container
iso.pool({ module, remote: '/run/lootless/host.sock' });   // or iso.cells({ ..., remote })
// sandbox host container (--network none, mem_limit, pids_limit)
startSandboxHost({ socketPath: '/run/lootless/host.sock', appDir: '/app/handlers' });
```

A container without a network still has a loopback interface, and the host's control socket is reachable by processes of the same user. The sandbox host therefore starts every sandbox through `lootless-nosocket` ([`deploy/sandbox/nosocket.c`](deploy/sandbox/nosocket.c)), a seccomp launcher that makes `socket()` fail: sandboxes cannot listen, connect, or reach the host socket. The Docker image in [`deploy/docker/Dockerfile`](deploy/docker/Dockerfile) builds it, and the host refuses to start without it unless you pass `launcher: false` (development only). Keep `maxChildren` (default 128) below the container's `pids_limit`.

The recommended settings are in [`test/os/compose.yaml`](test/os/compose.yaml). `npm run test:os` runs the attack suite in that setup and verifies that network access, sandbox-to-sandbox sockets, and memory bombs are contained.

For a whole deployment, [`deploy/docker/compose.yaml`](deploy/docker/compose.yaml) is a template: the app started by `lootless-start` and allowed to write only its data directory, the sandbox host and the key server without a network, and every service with a read-only filesystem, no Linux capabilities, no privilege escalation, and a process limit, from an image whose code is owned by root and run by an unprivileged user.

A production app also checks its host when it starts listening and logs what would let a bug in Node itself take everything: running as root, code (the package or its `node_modules`) the process can write, so a web shell would run on the next start, an enabled inspector, and no permission model. These are reported, not refused; `hostChecks: false` silences them, and `hostChecks()` returns them for your own health checks.

Every security claim above is backed by a test in [`test/`](test/); the attack scenarios are in [`test/attack-suite.js`](test/attack-suite.js).

## Vault: encrypt fields per user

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
  store: userKeyStore,                                    // get / create / replace / delete wrapped user keys (your DB)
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
| A deleted user's data in old backups | `vault.forget(userId)` deletes the user's key, and the key server refuses every copy of it from then on, including copies cached by other app instances or restored from a backup. That refusal lasts while the key server runs; for good, retire the KEK the backups were wrapped under (see key rotation) |
| Takeover of the app process, write-only fields | None of the values already stored: the app holds only the public key they are sealed to. While in control, the attacker sees new values as the app receives them |
| Takeover of the app process, other fields | No key: the app only asks the key server to seal or open values. While in control, the attacker can open values at the key server's rate: `usersPerMinute` distinct users (default 1,000), beyond which it refuses and raises `vault_rate_limited`. Access ends when the attacker is evicted |

- Set `usersPerMinute` to a little above your peak number of distinct users whose encrypted data is touched per minute. It bounds how fast a takeover can drain data; alert on `vault_rate_limited`.
- The key server and the app share a token (32 bytes). They prove it to each other on connect and encrypt everything after that under per-connection keys, so a process without the token can neither use the key server nor read or alter traffic, even if it sits on the socket path and relays. Unauthenticated connections get 2 seconds and 512 bytes, and at most 16 wait at once. Put the socket in a directory only the key server's user can write to. Generate keys and tokens with `generateVaultKey()`.
- `lootless-keyd` reads keys from the environment only and removes them from its environment at startup, so nothing it starts inherits them. On Linux the initial environment stays readable in `/proc/<pid>/environ` to the same user and root: run the key server as its own user.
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

## Shield: put Lootless in front of an existing app

Shield is a hardening reverse proxy for apps you cannot rewrite, in any language (Express, Next.js, Django, Rails, Laravel, ...). Run your app on localhost and Shield in front of it.

```js
import { createShield } from 'lootless/shield';

await createShield({
  upstream: 'http://127.0.0.1:3000',   // or { socketPath: '/run/app.sock' }
  allowedHosts: ['example.com'],
  trustProxy: true,                     // behind a load balancer that sets X-Forwarded-*
}).listen(8080, '0.0.0.0');           // like the app, Shield binds to 127.0.0.1 unless given a host
```

Or without writing code: `npx lootless-shield shield.json` (the file holds the same options plus `listen: { port, host, workers }`).

What it stops before the request reaches the app:

| Request shape | Examples from recent breaches |
|---|---|
| Headers only proxies or frameworks should set (`x-middleware-subrequest`, `x-original-url`, method overrides, spoofed `X-Forwarded-*`) are stripped and logged; so is every header with an underscore (`X_Real_IP`), which PHP, WSGI, and Rack read as its dashed name | Next.js middleware bypass (CVE-2025-29927) |
| Path manipulation is rejected, not normalized: `..%2f`, `%2e%2e`, `..;/`, `//`, `\`, NUL | Path-confusion auth bypasses in Spring, Tomcat, and proxies |
| Prototype-pollution keys (`__proto__`, `constructor`, `prototype`) in JSON bodies, form bodies, and query strings, on every method; JSON nested deeper than 64 levels; compressed request bodies (Shield cannot inspect them) | qs / body parser pollution, deep-nesting DoS |
| `Content-Length` together with `Transfer-Encoding`, unknown methods, protocol upgrades | Request smuggling |
| Cross-site state-changing requests (Origin, Fetch Metadata), unknown Host headers, oversized bodies, floods | CSRF, DNS rebinding, resource exhaustion |

And on the way back: upstream 5xx bodies are replaced (no stack traces or SQL errors), `Server` and `X-Powered-By` are removed, `nosniff`, `X-Frame-Options`, `Referrer-Policy`, and HSTS are added when the app does not set them, and cookies get `SameSite=Lax` (and `Secure` over https) when missing.

Limits: Shield is a filter, not isolation. A vulnerability whose request looks normal (an IDOR, a logic bug, an SQL injection in an ordinary parameter) still reaches the app. WebSocket upgrades are refused for now. The rate limiter is per process. Measured cost on one core: Shield's own checks are about 4% of its CPU time; the extra proxy hop adds about 3ms p50 and tops out near 6,000 req/s per process, so run several workers (`listen.workers`, or `serveCluster` from `lootless/cluster`) for more.

## Running

```bash
npm test          # 607 tests: security regressions, both isolation tiers × local/remote attack scenarios, API surface audit
npm run test:os   # Docker: attack suite against a network-less sandbox host (network and memory isolation)
npm run bench     # isolation performance
npm run bench:per-request   # per-request isolation: wasm vs cell vs process
sh wasm/build.sh  # rebuild the wasm engine (Docker); the hash must match src/isolation/wasm-engine.js
npm run example   # guestbook example → http://localhost:3000
npm run example:notes   # notes: sign-in, isolated API, broker.resource, Vault → http://localhost:3000
```

## Limitations

Moving an existing app? See [docs/MIGRATION.md](docs/MIGRATION.md) for every known friction point (tracking query parameters, CSP, templates, subdomain cookies, paths, Express middleware) and how to handle it.

- The rate limiter and the example session store are in memory. Multi-instance deployments need a shared store.
- The cell tier shares a process per shard. V8 engine bugs and Spectre-class side channels are a documented residual risk; use the process tier for high-assurance routes.
- Vault cannot tell an attacker who controls the app process from the app: such an attacker opens values at the key server's rate limit until evicted. It never obtains keys.
- No external security audit yet.

## Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability.

## License

[Apache-2.0](LICENSE)
