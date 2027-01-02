# Lockdown: refuse the usual steps from a bug to code execution

Most remote code execution in Node apps passes through one of a few steps: a string becomes code (`eval`, `new Function`, reached through template injection, an unsafe deserializer, or a `constructor.constructor` chain), a polluted prototype feeds a gadget, code is loaded from a URL, or the app starts a process. Lootless refuses them in two layers, and prefers the one enforced from below:

**`lootless-start`** runs the app under Node's permission model and V8 flags, so Node and V8 refuse these steps, not JavaScript that an attacker could work around: `eval` and `Function` (and their async and generator siblings), starting processes or workers, native addons, writing outside the directories you allow, reading outside the project, `process.binding`, `__proto__`, and SIGUSR1. The other road to Node's internal modules, an object that names one when it is cloned or sent to a port, is closed in JavaScript before the app's first line; what Node itself clones (`Blob`, streams, `FileHandle`, keys) goes on. So is `v8.setFlagsFromString`, since some of V8's flags name a file that V8 then writes past the permission model: `--expose-gc`, `--max-old-space-size`, and `--max-semi-space-size` can be set while the app runs, and any other flag goes where the app is started (`NODE_OPTIONS`, or the command line). `NODE_DEBUG` is ignored, for the app, its workers, and the processes it forks: Node's debug output hands Node's own objects to code of the app.

```sh
npx lootless-start --allow-write ./data app.js     # --allow-code-generation, --allow-child-process, ... when an app needs them
```

With `childProcess` in the policy (or `--allow-child-process`), what the app starts with `child_process.fork()` or `cluster` is started with the app's own limits: of the options it passes to Node, only those that tune it (memory, warnings, source maps) are kept, and others are refused. Variables that name native code to load (`LD_*`, `DYLD_*`, `OPENSSL_CONF`, `OPENSSL_MODULES`, `OPENSSL_ENGINES`, `GCONV_PATH`) are those `lootless-start` itself was started with, whatever `env` says. A program started with `spawn`, `exec`, or `execFile`, another Node among them, has no limits but the operating system's.

The project is the outermost folder above the app with a `package.json` and `node_modules` or a lockfile (a workspace root), never the home folder or a filesystem root; it is printed at startup, and `--root` sets it. A directory the app may write, it may read, and code is never loaded from it, from the app's first line. Permission options in `NODE_OPTIONS` are ignored, however they are written (quoted, or with `_`). A path with `*` in it is refused, since Node would take it for a wildcard. On Node 26, whose permission model covers the network too, the app is given it: where it may connect is [egress](EGRESS.md)'s to say. After the preload, `module.registerHooks` and `module.register` are refused: a module hook can give any module any source, which is code from strings by another way. Loaders that need hooks (tsx, a coverage tool) run before it, from `NODE_OPTIONS="--import ..."`.

`lootless-start --learn app.js` (or the entry your tests start) runs the app without the permission model or the refusal of code from strings, and writes what it used to `lootless.policy.proposed.json`: each entry with a `TODO` reason and where it came from. Anything used after the app accepted its first connection is marked (a request may have chosen it, even from a queue or a stream event later on); only what it did while starting is not. A folder that holds the app's code, the project root, and its configuration files are never proposed as writable: they become notes. Nothing is applied. It is refused with `NODE_ENV=production` (in any case): learn from tests, not from traffic. Learning trusts the code it runs, since nothing is refused meanwhile: a package that wants to hide what it does can (through `process.binding`, or by writing to the report pipe as a worker without the preload could). Worker threads are learned too, child processes are not followed, and a worker with `env: SHARE_ENV` is noted but not observed.

## The policy file: `lootless.policy.json`

**`lootless.policy.json`** is where an app declares what it needs beyond that, each with a reason. Every protection stays on; the policy lists only exceptions, so a reviewer reads one file to see what the app may do, and a pull request that widens it changes that file. `lootless-start`, lockdown, egress, and `lootless-check` read it from the project root, and when it exists it is the only source of exceptions (`lootless-start` refuses its `--allow-*` options, `createApp` and `guardEgress` their egress destinations).

```json
{
  "version": 1,
  "allow": {
    "write":        [{ "path": "./data", "reason": "uploads and logs" }],
    "read":         [{ "path": "/etc/app/ca.pem", "reason": "the database's CA certificate" }],
    "addons":       [{ "package": "bcrypt", "reason": "password hashing" }],
    "codeGeneration": [{ "package": "ejs", "reason": "templates compiled at run time" }],
    "vm":           [{ "package": "jsdom", "reason": "runs a page's scripts, which cannot be recorded" }],
    "childProcess": { "reason": "image conversion with an external tool" },
    "worker":       { "reason": "CPU-heavy reports off the event loop" },
    "proto":        { "reason": "an old library reads __proto__" },
    "sqlite":       { "reason": "the app's database is node:sqlite" },
    "egress":       [{ "to": "api.stripe.com:443", "reason": "payments" }, { "to": "10.0.0.0/8:5432", "reason": "the database" }],
    "egressMetadata": { "reason": "the AWS SDK takes credentials from the instance role" }
  },
  "gate": { "mode": "enforce" },
  "nodeAdvisories": { "mode": "enforce" },
  "check": {
    "ignore": [{ "rule": "dynamic-load", "path": "src/i18n/**", "reason": "locales from a fixed list" }]
  }
}
```

`node:sqlite` is switched off unless `allow.sqlite` (without a policy, `--allow-sqlite`) turns it on: Node's permission model does not reach it, so SQL (`ATTACH`, `VACUUM INTO`) reads and writes any file the app's user may, whatever `read` and `write` say. An app that uses it relies on file permissions and a read-only file system for that, and must not let input into SQL text.

`node:ffi` (Node 26), which calls native code, is switched off and has no entry: use a native addon, installed as a package and named in `allow.addons`.

The policy is read from the project root only. One in a folder between the app and the project root (a workspace package, an app below the repository's lockfile) stops the app instead of being ignored: move it next to the lockfile, or run the app from a copy of its folder outside that project. Unknown keys, a missing reason, and paths that do not exist stop the app before it starts, naming the field. Paths are compared by their canonical names (case and Windows short names resolved). A write path may not hold code: the project root, `package.json`, `node_modules`, the entry file or a folder above it, a module file, or a package (a folder with a `package.json` or `node_modules`, up to four levels down); and no module loads from a folder the app may write. Native addons load only from the packages under `allow.addons`, from the app's first line: the package installed for the project (`node_modules/<name>`, or pnpm's store entry for it), not a copy bundled inside another package. `allow.worker` lets the app start worker threads (`createTemplates` needs it). Their code must be a file, as for other modules: a worker from a string (`eval: true`), from a `data:` or `http:` URL, or from a directory the app may write is refused from the app's first line. A worker runs under the same flags, so `execArgv` is refused: Node starts a worker given `execArgv` of its own (even `[]`) without the permission model and without the preload, by design, since `--allow-worker` trusts the code that creates workers. The worker holds to the rest itself, whatever its creator does: one that does not start from a file ends before any of its code runs. A worker's `env` is the one the app passes, with lootless-start's values put back, and it is always enforced.

`allow.worker` is still a grant to all code of the app, hostile code included. Node itself gives a worker fewer limits for the asking and trusts the code that asks, so what holds a worker here is a check in JavaScript, in the same thread as the code it checks. It is there for a bug that reaches `new Worker()`, and it is tested against code that tries to get around it, but it is not a boundary for code that already runs in the app, as V8's flags and the permission model without `allow.worker` are. Grant it when the app needs it. Code that is not trusted goes in a [sandbox](ISOLATION.md), not in a worker.

What `NODE_OPTIONS` loads (`--require`, `--import`, `--loader`) runs before most of these checks, in the app and in every worker. Its names are looked up once, when the app starts, and nothing it loads comes from a folder the app may write. Prefer a loader that registers its hooks with `module.registerHooks()`: for one that calls `module.register()`, or is named by `--loader`, Node keeps a thread of its own. That thread runs under the permission model, starts no workers, and does not reach Node's internal modules, but it has none of the other checks of this page, the one on writable folders included, and code in the app can send it modules to run.

## Requests, checked before the app: `gate`

Under `lootless-start`, every HTTP request is checked before the app's own code sees it, whatever framework the app uses and without a change to it: `http`, `https`, and `http2` servers, WebSocket upgrades, and `Expect: 100-continue`. These are the checks [Shield](SHIELD.md) and `createApp` make, from the same code.

```json
{
  "version": 1,
  "gate": {
    "mode": "enforce",
    "except": [
      { "rule": "encoded-separator", "reason": "project paths hold %2F" },
      { "header": "x-http-method-override", "reason": "old clients can only POST" }
    ]
  }
}
```

| `mode` | |
|---|---|
| `report` (the default) | Nothing changes for the app. What `enforce` would refuse is said on stderr: the first of a kind at once, then at most one line in ten seconds with a count, without query strings. |
| `enforce` | A request with two readings gets a 400 and does not reach the app. Headers only a framework or a proxy sets are taken out. Node's HTTP parser stays strict. |
| `off` | No checks; needs a `reason`. |

Start with `report`, read what it says under real traffic, then set `enforce`. Without a policy file, `lootless-start --gate enforce app.js` does the same.

| Rule | What it refuses |
|---|---|
| `framing` | `Content-Length` with `Transfer-Encoding`, or either in an unusual form, more than one `Host`, an HTTP/2 `:authority` and `host` that differ (but for case, and the port of the scheme: `a.example:443` is `a.example` over https), and a request with as many headers as Node reads (1000, or `maxHeadersCount`): the rest of them would not be known. It takes no exception. What follows a refused request on its connection is not read. |
| `target` | A request target that is not a path (`GET http://other/`). With an exception, the path in it is still checked. |
| `fragment` | `#` in a request target |
| `encoded-separator` | `%2f`, `%5c`, `\`, or `%00` in the path. With an exception, `..` between encoded separators is still refused. |
| `dot-segment`, `empty-segment` | `.`, `..` (encoded too), `..;x`, and `//` |
| `encoding`, `control-character` | `%` sequences that are not UTF-8, and control characters |
| `lenient-parser` | `insecureHTTPParser: true`, `httpValidation: 'insecure'`, and `--insecure-http-parser`: `enforce` ignores them |

The headers taken out are `X-Original-URL`, `X-Rewrite-URL`, `X-HTTP-Method-Override` and its other names, `X-Middleware-*`, `X-Invoke-*`, `X-Matched-Path`, and `X-Now-*`, in any spelling read as the same name (`X_Original_URL`). If a proxy you run sets one of them for the app, name it in `except`. `X-Nextjs-*` and `X-Middleware-Prefetch` stay, since Next.js's own code in the browser sends them. `X-Forwarded-*` and the like stay too: the gate cannot know whether a proxy is in front.

A letter or digit that is encoded for no reason (`/%61dmin`) is said in both modes and refused in neither: the app reads `/admin`, and a rule in front of it that compares text does not.

What it does not do: headers after a body (`req.trailers`), what `shouldUpgradeCallback` is given, and HTTP/2 sessions an app starts itself with `http2.performServerHandshake()` are not checked. It reads what Node has parsed, not the bytes, so it does not replace a proxy that parses requests strictly, and it does not limit rates, sizes, or times. It checks requests; it is not a barrier against code already running in the app.

## The Node version: `nodeAdvisories`

Lootless stands on Node's HTTP parser, TLS, `JSON.parse`, and permission model, and cannot make up for a hole in them. `JSON.parse` in Node 26 before 26.15.1 (CVE-2026-143945) let whoever sends JSON run code on the server, with Shield in front or not: Shield parses the body too. The fix for that is another Node.

`lootless-start` compares the running Node with the known vulnerabilities of its release line and says on stderr how many there are, the worst of them, and the version that has them all fixed. A production app says the same in its log when it starts listening (with the other [host checks](ISOLATION.md)), also under plain `node`. A line whose support has ended is said too.

```json
{
  "version": 1,
  "nodeAdvisories": {
    "mode": "enforce",
    "except": [{ "cve": "CVE-2026-21713", "reason": "the app verifies no HMAC with Web Crypto" }]
  }
}
```

| `mode` | |
|---|---|
| `report` (the default) | The app starts, and the vulnerabilities are said. |
| `enforce` | `lootless-start` does not start the app on a Node with a known vulnerability that is not in `except`. A line out of support is reported only, so that no app stops starting because a day has passed. |
| `off` | Nothing is said; needs a `reason`. |

The list ([`src/node-advisories.json`](../src/node-advisories.json)) comes from the Node project's changelogs, its list of vulnerabilities, and its security announcements, and is as old as the version of Lootless you run: nothing is fetched. A vulnerability published later is not in it, so silence does not mean that a Node is safe; watch [Node's announcements](https://nodejs.org/en/blog/vulnerability) and update both. It goes by the version number: a distribution's Node with fixes added under an old number is reported all the same (name them in `except`), and every earlier version of a line counts as affected.

## Templates compiled ahead of time: `lootless-build`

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

The compiled module renders exactly what the engine renders: [`test/compat/build.test.js`](../test/compat/build.test.js) compares the output of all four engines, with includes, layouts, and escaping, in a process that refuses code generation. ejs and pug templates render without the engine; handlebars and nunjucks use their runtimes, which generate no code, and the module exports `handlebars` and `env` for helpers and filters. `--options` passes compiler options (ejs `async`, `delimiter`; pug `pretty`). Schemas compile ahead of time the same way, with [Ajv's standalone code](https://ajv.js.org/standalone.html) and fastify's standalone validator and serializer compilers. Code generated from what an app is given at run time cannot be compiled ahead of time: fastify's router (`find-my-way`) builds functions from the routes, and better-sqlite3 builds row objects from a query's columns. For that, there is the policy:

## Code generation for named packages: `lootless.codegen.lock`

**Code generation for named packages, of recorded code only.** V8 keeps refusing `eval` and `Function` for the whole process. Each package under `allow.codeGeneration` gets, as its modules load, the `Function` of a separate realm, and that realm compiles a string only when its hash is in `lootless.codegen.lock`, next to the policy. A template engine, a schema compiler, or a router generates the same source from the same template, schema, or routes, so the app records what it generates and the lock pins it:

```sh
npx lootless-start --codegen record app.js    # run the app or its tests; what it generates is added to lootless.codegen.lock
npx lootless-start app.js                      # enforced: a source not in the lock is refused before it becomes code
```

Recording covers the app's first process. In worker threads and in processes it forks (`cluster`), the lock is always enforced: record with the app running in one process.

A template injection in an allowed engine (`<%= process.env.SECRET %>`, `<%= this.constructor.constructor('return process')() %>`) is a template never recorded, so it is refused: [`test/compat/ssti.mjs`](../test/compat/ssti.mjs) runs a set of payloads against ejs, and each one fails. Review a change to the lock like a change to code, since it lists what may run. The lock holds hashes; `--codegen record` also writes each source it records to `lootless.codegen.sources/<hash>.txt` (the package, the kind of function, its parameters and body, each line after `| `, the project root shown as `{{ROOT:...}}` and characters a reader would not see, such as control and bidi characters, as `{{U+XXXX}}`; a file holding them raw is not a source), as text, so that a reviewer reads what a hash allows. `lootless-check --since` lists the files of the hashes a change adds, and names any hash whose file is missing, does not hash to it, or names another package, and any changed source file that is not the source of a hash in the lock: a lock line without a readable source is one to refuse, or to record again. Any function the realm makes leads to the realm's `Function` (through `.constructor`), so code in another package that gets hold of one can compile a recorded source too: the lock, not who calls, is what decides. The lock also holds when the project moves, and on another OS: the project root inside a source (ejs puts the template's file name there) is replaced before hashing, and so are the separators of the path below it, when the path is written as `JSON.stringify` writes it (`"C:\\app\\views\\a.ejs"` on Windows, `"/app/views/a.ejs"` elsewhere; a source file shows them as `{{ROOT:path}}` and `{{ROOT:/}}`). A path written another way (a raw `C:\app\views`, or `C:/app/views` on Windows) keeps its own hash on Windows, since it does not read as the same code: a `\` escapes the next character, and a `/` ends a regular expression. pug writes a file name with `/` as `\u002F`: on Linux and macOS that form is replaced too, under a kind of its own (`\u002F` does not end a regular expression), so a pug lock holds when the project moves but differs between Windows and the rest. A source that holds the marker text itself (a NUL then `ROOT:`) is refused. A lock of version 1 (before 0.11) hashed the separators as they were: the app refuses to start with one, and `--codegen record` records it again (delete `lootless.codegen.sources/` first, or its old files stay). `--codegen report` allows unrecorded code and names it on stderr, to find what a test run missed; with `NODE_ENV=production`, `record` and `report` are refused, since what runs there must have been recorded and reviewed first. Lines on the record pipe count only with that run's key, which the app never sees. A template, schema, or route made at run time from input (user-written templates, per-tenant schemas) is never in the lock: that input is untrusted code, so run it in a separate isolate ([`iso.transformer()`](ISOLATION.md#isolation-experimental-limit-what-a-breach-can-reach)), not here.

Inside the realm, generated code sees that realm's globals, not Node's: there is no `process`, `require`, or `Buffer`, and `import()` is refused (in code that was not recorded, before it compiles: Node would reject it with an error of the main realm). The realm's global bindings cannot be replaced and its built-ins are frozen, and `Error.prepareStackTrace` gets call sites without their receivers. Lootless's own hooks and checks use built-ins and Node functions (`crypto.hash`, `fs.realpathSync`) captured at startup, so they do not change if another one does. Worker threads get the same preload (native addons only from `allow.addons`; code generation enforced). A package linked into `node_modules` from elsewhere (a workspace) does not get the realm, since Node loads it from where it really is: install it, or compile its templates ahead of time. This limits what recorded code can do, and what code that reached the realm anyway could do (under `--codegen report`), but the realm is not a sandbox. Objects the app passes in, such as a template's data and helpers, lead to the main realm's built-ins, and code that reached the realm could change those for the rest of the app. From a function of the app written in sloppy mode (CommonJS without `'use strict'`), it can also follow `.caller` to that function's arguments. The lock is what keeps such code out.

`eval` inside generated code is indirect: it sees globals, not the generated function's locals. Name the packages that call `Function`, which may be a dependency (fastify's router, `find-my-way`; pug's `promise`): under `lootless-start` the refusal names the package that called and the entry to add (V8's own message names neither), and its stack starts in that package. With such a policy and a recorded lock, every library in [the table of libraries](#in-the-process-applisten) works except lodash's `_.template`, which takes `Function` from `globalThis`; `allow.codeGenerationEverywhere` is the whole-process exception, for that. Objects made by generated code belong to the realm: a better-sqlite3 row is a plain object, but `row instanceof Object` is false, and a refusal is the realm's `EvalError`, so check `e.name`. On Node 22.19 to 22.22, a CommonJS module that `require()`s an ES module (Lootless itself, for one) fails to load while the realm is in use, because of a Node bug fixed in 22.23; `lootless-start` warns, and Node 22.23 or later, or 24, has no such limit.


### `vm`: recorded code only, or `allow.vm`

**`vm` compiles recorded strings only.** V8's flag refuses `eval` and `Function`, not `vm`: `vm.runInThisContext`, `new vm.Script`, `vm.compileFunction`, `vm.runInNewContext`, `vm.runInContext` (and `vm.SourceTextModule`, where Node has it) compile a string in the main context, with `process` and all of Node, whatever the flag says. A library that compiled templates that way would let a template injection past the lock. Under `lootless-start`, each of them compiles a string only when its hash is in `lootless.codegen.lock`, whoever calls it, as for the realm of `allow.codeGeneration`: `--codegen record` records what the app compiles with `vm` (the source file names the function, `kind: vm.runInThisContext`), and anything else is refused, naming the package. Without a policy there is no lock, and every string compiled with `vm` is refused. None of the 25 libraries of the [compatibility matrix](../test/compat) compiles with `vm` while the app runs (knex loads a module loader that does, in its migration CLI only).

A package that must compile what it cannot record, such as jsdom running a page's scripts, is named in `allow.vm`: it compiles any string, recorded or not, so it is trusted with whatever reaches it. `lootless-check --since` lists a new entry as a widening. New contexts (`vm.createContext`, `runInNewContext`) refuse `eval` and `Function` of their own from the app's first line, except for a package in `allow.vm`. Who calls is read from the stack. A frame can be given any file name only by code that compiles, so code that is not in `allow.vm` may not name what it compiles after a file of Lootless or of a package in `allow.vm` (the `filename` option, or `//# sourceURL=`), and while a stand-in `globalThis.Error` is in place no caller is trusted. It may not pass `cachedData` either: V8 checks a code cache against the length of the source only, so a cache made from other code of that length would run instead of the source the lock checked. A REPL (`node:repl`) evaluates what it reads through Node's internals, past the guard, so loading it is refused unless the package that loads it is in `allow.vm`. A package in `allow.vm` that calls a function it was given (`trusted.each(inputs, vm.runInThisContext)`) calls it as itself: hand `vm`'s functions to nothing. Workers are always enforced: under `--codegen record`, what a worker compiles with `vm` is refused, not recorded; record it from the main thread. Lootless's own fixed sources (the sealed realm's setup, `lootless-build`'s syntax check) are not checked, nor is Node's own `runInNewContext('this')` from its `internal/util` (Node 22's web streams call it when a `fetch` sends a body). A reference to `vm`'s functions taken by code that ran before `lootless-start`'s preload (none does) or Node's internal bindings are not covered (`process.binding('contextify')` is refused under `lootless-start` by Node's permission model). Node's own `vm` tests run against the guard in CI ([`test/node-conformance`](../test/node-conformance)).

## Templates compiled at run time: `createTemplates`

**Templates compiled at run time: `createTemplates`.** For a views folder without a build step, or templates that users write, the engine can run outside the app's process entirely. It runs in a worker, inside a sealed realm that has no Node and no object of the app:

```js
import { createTemplates } from 'lootless/templates';
const templates = createTemplates({ engine: 'ejs', views: './views' });   // ejs, pug, handlebars, nunjucks
app.engine('ejs', templates.express);                                    // Express: res.render as before
await templates.renderString(page.template, data);                       // a template a user wrote: no code (below)
```

The engine and its dependencies are loaded into the realm file by file, with Node's built-ins replaced by small shims. Templates read only the views folder, and one given as a string reads no file at all. There is no `process` (only a stand-in with an empty env), and no `require`, `Buffer`, timers, network, or `import()`. Once the engine has loaded, the realm's built-ins and global bindings are frozen, and so are the engine's exported functions and their prototypes (pug's runtime is inlined in each template rather than shared). RegExp's legacy statics (`RegExp.input`, `$1`), which hold the last match and so the previous render's data, are removed, as are `Atomics.waitAsync` (a timer), shared memory, and finalizers. Objects an engine keeps its own state in (its caches, handlebars' parser) are shared by the renders of one worker: a view that got code running could change them for later renders. Only strings cross: data goes in as JSON with dates kept, and the result comes out as a string. So a template injection, or a template an attacker wrote, reaches neither the app's objects nor Node, and the app's process still generates no code.

Engine templates come only from the views folder. A render that runs past `timeoutMs` (1000), or a worker that goes over `memoryMb` (64), fails that render alone, and the worker is replaced, though not for every way of allocating: code that grows an array of small values fast can reach V8's heap limit before Node stops the worker, and that ends the process. That is why a template a user wrote never runs in an engine here: [`renderString`](#templates-users-write-renderstring) bounds its memory inside its interpreter, and a user's template that must be ejs or pug goes to the wasm tier, whose memory is a fixed WebAssembly memory. Past `maxQueue` (256) renders waiting, a render fails at once. The worker itself is built as if a template could get out of its realm: it can turn no string into code, and its built-ins are frozen. [`test/templates.test.js`](../test/templates.test.js) attacks a realm with `fs` in hand, and [`test/compat/templates.test.js`](../test/compat/templates.test.js) runs ejs and pug payloads.

Each engine renders exactly what it renders in the app, with includes, layouts, and partials; the compat suite compares all four. With ejs, a render costs about 0.15ms more than in the app (0.2ms against 0.05ms for a page with two includes). The first render costs about 130ms, to start the worker and load the engine. Under `lootless-start`, declare `allow.worker`. Helpers and filters written as functions in the app do not reach the realm, and ejs async templates are not supported. The worker shares the process, so it is not a boundary against a bug in V8; for that, use [`iso.transformer()`](ISOLATION.md#isolation-experimental-limit-what-a-breach-can-reach) on the wasm tier.

## Templates users write: `renderString`

A template that a user writes (a shop's product page, an email, a notification) is written in a language that cannot run code. `templates.renderString(source, data)` renders a subset of [Liquid](https://shopify.github.io/liquid/), whatever the engine, and `createTemplates()` with no engine is enough for it:

```js
const userTemplates = createTemplates();
await userTemplates.renderString('<h1>{{ shop.name }}</h1>{% for p in products limit: 10 %}<p>{{ p.title | upcase }}: {{ p.price | times: 1.2 | round: 2 }}</p>{% endfor %}', data);
```

- **No code.** A template is parsed into a tree and interpreted: nothing is compiled, no value is ever called, and of the data only own properties of objects and the elements of arrays (plus `size`, `first`, `last`) are read. `constructor`, `__proto__`, and methods are not reachable, and a filter is one of a fixed list, so a name like `valueOf` is an error, not a lookup.
- **Every output is escaped**, and no filter turns that off (`escape` is accepted and does nothing more, so a template written for Liquid is not escaped twice). The template's own text is the author's markup, and goes through the allow-list below.
- **No files.** There is no `include`, `render`, or `layout`: a template reads nothing but its data.
- **Bounded.** `limits: { templateBytes: 65536, depth: 32, steps: 100000, outputBytes: 1048576 }`: the template's size, block nesting, the steps a render takes (outputs, conditions, loop iterations, filters, and each element of a list a filter goes through), and the length of any string a render builds, checked before a filter builds it. A render that runs past `timeoutMs` fails like any other.
- **Mistakes name the line:** an unknown tag or filter, an unclosed block, or a limit is an error with code `ERR_LOOTLESS_TEMPLATE` (`line 3: unknown filter "upcasee"`), to show the template's author.

The language: `{{ value | filter: arg }}`; `if`, `elsif`, `else`, `unless`, `case`/`when`; `for x in list` with `limit:`, `offset:`, `reversed`, `forloop`, and `else`; ranges `(1..5)`; `assign`; `capture`; `comment`; `raw`; whitespace control `{%- -%}`. Filters: `upcase`, `downcase`, `capitalize`, `strip`, `lstrip`, `rstrip`, `strip_newlines`, `append`, `prepend`, `replace`, `replace_first`, `remove`, `remove_first`, `truncate`, `truncatewords`, `split`, `url_encode`, `escape`, `default`, `size`, `date` (UTC; `%Y %m %d %e %H %I %M %S %p %B %b %A %a %j`), `plus`, `minus`, `times`, `divided_by`, `modulo`, `round`, `ceil`, `floor`, `abs`, `at_least`, `at_most`, `first`, `last`, `join`, `reverse`, `sort`, `uniq`, `compact`, `map`, `where`. Dates in the data arrive as ISO strings. A render of a page with a 20-item loop costs about 0.2ms in the worker, the HTML filter included; the first render about 30ms, to start it.

Liquid itself is the model, not LiquidJS: in 2026 alone LiquidJS published 18 advisories (among them code execution through a filter name, prototype reads past `ownPropertyOnly`, and filters that grow memory past its limit). Each of those classes is a test in [`test/user-templates.test.js`](../test/user-templates.test.js). It still runs in the template worker, which can turn no string into code, so a bug in the interpreter would find nothing there either.

### The HTML it may make

The result keeps only allowed tags and attributes. The default, `USER_HTML`, is text, headings, lists, tables, links, and images. Give another list for all renders (`createTemplates({ html })`) or for one:

```js
await userTemplates.renderString(source, data, { html: { tags: { p: [], b: [], br: [], a: ['href'], img: ['src', 'alt'] } } });
```

- **The finished HTML is filtered**, template and data together, so a tag put together from pieces (`<{{ x }}>`) is seen as the tag it is. It is read once and written anew: balanced tags and quoted attributes, with nothing copied from the markup.
- **A tag that is not allowed is dropped and its text kept** (in a table, the text gets a cell; `table` needs `tr` and `td` allowed too). `script`, `style`, `svg`, `math`, `iframe`, `template`, `textarea`, `select`, and others whose content is not text of the page are dropped with what is in them.
- **URLs** are `http`, `https`, `mailto`, `tel`, or relative; an image's only `http`, `https`, or relative.
- **Some things cannot be allowed**, and naming them is an error at once: the elements above, forms, `on...` handlers, `style`, `id`, `name`, and `data-...`. `class` can be, but is not by default: with your stylesheet's classes, an author can make their text look like a part of your page.
- **It stays where you put it.** An extra `</div>` or `</td>` is dropped, so the result does not leave the element it is in. Put it in as content (inside a `div`, a table cell, a list item), not in an attribute, a `script`, a `p`, or a link: a `div` in the result ends a `p` around it, and a link in it ends a link around it, as anywhere in HTML.
- **`html: 'any'`** keeps the author's markup as it is, scripts included, as an email with its own `<html>` and `<style>` needs. Show such pages on an origin of their own (a subdomain without the app's cookies).

What is left to the author: links and images can point to any site (an image tells that site who looked at the page), your own included (`<img src="/logout">` is a `GET` with the reader's cookies, so a `GET` must not change anything), and text can say anything, `{{ }}` included: do not mount Vue, Angular, or another library that compiles the page's HTML over it. Limit image hosts with the CSP (`img-src`), and keep the nonce CSP. For templates that must be written in ejs, pug, or Handlebars, which are programs, use the wasm tier ([Isolation](ISOLATION.md#running-what-users-write-templates-plugins-scripts)).

## In the process: `app.listen()`

**`app.listen()`** locks the process down too, with what no ordinary library does at run time and V8's flag does not cover: nothing can be added to JavaScript's or Node's built-in prototypes (`Object.prototype`, `Array.prototype`, `Buffer`, `EventEmitter`, streams, `URL`, `Headers`, `Intl`, `Temporal`, ...), so a polluting merge fails instead of planting a gadget; code is not loaded from `data:` or `http:` URLs, from a file URL with a query or hash (which re-runs a module), or from a directory `lootless-start` lets the app write; `Module.prototype._compile` does not compile strings (under `lootless-start`, this and the refusal of `data:` and `http:` URLs hold from the app's first line, not only from `app.listen()`: the module `Module.prototype.load` is loading compiles once, whatever its extension, so a require hook that transforms a file, as pirates or node-hook do, keeps working; any other call must pass the file's own content, and once `Module.wrap` is replaced nothing compiles); and a worker's code is a file, not a string, a `data:` or `http:` URL, or a file in such a directory. `vm` itself is not refused by `app.listen()`, since some libraries load it, but where eval and `Function` are refused (under `lootless-start`, or strict), a context made with `vm` refuses them too: Node otherwise allows them in every new context, whatever V8's flag says. Under `lootless-start`, a string compiled with `vm` must also be recorded ([below](#vm-recorded-code-only-or-allowvm)). Overriding an inherited method on your own objects still works; replacing an existing member such as `toString` through pollution is not refused, and only breaks things. `lockdown: false` turns it off.

[`test/lockdown.test.js`](../test/lockdown.test.js) attacks a deliberately vulnerable app (`new Function` on input, `eval`, a constructor chain, a naive deep merge, `import()` of input, `process.binding`): without protection every payload runs; under `lootless-start` with the default lockdown none does.

`lockdown: { strict: true }` adds the same refusals in JavaScript for processes not started by `lootless-start` (`eval` and `Function`, `Module.prototype._compile` on a string, late loads of `child_process`, `cluster`, `vm`, `worker_threads`, `inspector`, `repl`, `wasi`, `ffi`, `vfs`, module hooks, `process.binding`, `process.dlopen` outside `node_modules`, `process.execve`, and the inspector), enforced in production and reported in development. It is a deny list: it needs updating as Node adds APIs (a surface audit, [`test/lockdown-surface.test.js`](../test/lockdown-surface.test.js), fails when the Node in CI exposes one that was not reviewed), and code that already runs can use references taken before it (a library holding its own `Function`, such as lodash's `_.template`). Shield and the key server run strict, since they run only Lootless code.

Code generation is what conflicts with libraries. Measured with 25 common libraries and TypeScript, in CI on every change ([`test/compat`](../test/compat)):

| Library | Default lockdown | `strict: true` | `lootless-start` |
|---|---|---|---|
| express, zod, joi, lodash, axios, jsonwebtoken, pino, winston, pg, mysql2, mongoose, knex, graphql, socket.io, nodemailer, dayjs, uuid | works | works | works (`_.template`: needs `--allow-code-generation`) |
| bcrypt | works | works | works with `--allow-addons` |
| ejs, handlebars, pug, ajv, fastify | works | compile templates and schemas, and call fastify's `ready()`, before `listen()` | templates compiled ahead of time work (`lootless-build`), as do Ajv standalone schemas; otherwise `allow.codeGeneration` with a lock (V8 refuses from the first line, so ejs and pug do not even load); fastify's router needs the policy |
| nunjucks, better-sqlite3 (builds row objects with `Function`; `node:sqlite` does not) | works | refused | nunjucks: works compiled ahead of time (`lootless-build`); better-sqlite3: `allow.codeGeneration` with a lock (and `allow.addons`) |
| TypeScript | works (tsx) | works (tsx) | works with Node's own type stripping (`lootless-start app.ts`); tsx writes a cache, so it does not start |

The default lockdown conflicts with none of them. Whatever the layer, this makes it much harder to turn a bug into code execution; it is not a sandbox. Memory corruption (in V8, Node, or a native addon) is out of reach of anything inside the process, and neither layer covers the network ([egress](EGRESS.md) does). [Isolation](ISOLATION.md) and [Vault](VAULT.md) limit what such a bug can take.

## Is it set up: `lootless-doctor`

```bash
npx lootless-doctor app.js                                  # or a folder; exit 1 when something fails
npx lootless-doctor --connect --strict app.js               # where the app will run: also try its destinations, and fail on warnings
npx lootless-doctor --sandbox-host /run/lootless/host.sock  # and the sandbox host
```

It says before the start what `lootless-start` would say at it, and what neither says: whether this Node has known vulnerabilities and is of a line Lootless was reviewed for; whether `lootless.policy.json` is valid, is where it is looked for, and names only packages that are installed; whether `lootless.codegen.lock` is there and covers the packages of `allow.codeGeneration`, and each recorded source is the one its hash stands for; whether the process is root, and what `NODE_OPTIONS` turns on. Each finding says what it means and what to change.

| Level | Means |
|---|---|
| `fail` | `lootless-start` refuses, or a part of the app will not work |
| `warn` | it runs, with a hole or a stale entry (`--strict` fails on these too) |
| `info` | a choice worth knowing, such as a gate that only reports |

It runs none of the app's code and writes nothing. It opens a connection only when asked: `--connect` goes through the policy's own egress guard to each entry of `allow.egress` that names one host and a port, and closes it at once; `--sandbox-host` asks the socket whether a sandbox host is there, which starts no sandbox. Run it where the app runs (the same image and user): a finding about the machine is about the one it runs on. `--json` is for tooling.

What it cannot tell: whether the app generates code by now that is not recorded (`lootless-start --codegen report` does), and anything about your source, which `lootless-check` reads.

## Before deploying: `lootless-check`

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
| `unreadable` | a file where too many `/` could start a regular expression or divide to tell what is code |
| `lodash-template` | `_.template()`, which compiles with its own `Function` and so escapes the runtime refusals |

In a pull request, `--since <ref>` checks the change against where it started (the merge base of `<ref>` and `HEAD`). It reports only the findings the change brings in: in a line it changed, in the arguments of a call it changed (`exec(\n  cmd)` when only `cmd` changed), through an import it changed (`execFile as run` becoming `exec as run`), after a removed `lootless-ignore` comment, in a file git does not track, or in code that the base's version of the file did not have as code (a comment around it taken away). A new `lootless-ignore` comment that covers a finding is listed as widening, with its reason. A moved file counts as new code, and a file the change touched is scanned even where the walk skips (a dot-folder, `dist`, a file over 2MB). It reads the diff as text whatever `.gitattributes` says, and a path that is a link is refused (exit 2), not skipped; so is a symbolic link the change adds that leads to something this run did not scan. Git is run from `PATH` by its absolute path, never from the repository or the current folder. The others are counted, so an app with old findings can fail on new ones while it fixes the rest. It also compares `lootless.policy.json` and `lootless.codegen.lock` with the merge base, for the project of every path given: removing the policy file, or turning a path it names into a link, counts as widening. It lists what the change allows that was not allowed before (a folder it may write, a package that may generate code, a switch turned on, a rule `lootless-check` no longer reports), new recorded code by package, and what it narrows:

```sh
npx lootless-check --since origin/main src                   # add --markdown >> "$GITHUB_STEP_SUMMARY" for the PR's summary
```

Widening is often right, so it is reported, not failed, unless `--fail-on-widening` is given. [docs/ADOPTING.md](ADOPTING.md#keep-widening-reviewed) has a CI recipe that sends these files to a reviewer.

It reads tokens (comments and strings are skipped, code inside `${}` is code) and follows names imported from `vm`, `child_process`, and lodash; it does not follow types or values across files, so an options object built elsewhere (`spawn(cmd, args, opts)`) is not inspected. It does not know JSX text from code: a quote or a comment sign between tags (`<p>/* </p>`) can hide what follows it, so read those by eye. Only files with a JavaScript or TypeScript extension are read; `require('./x.txt')` runs any file as code. A finding is something to review, not proof of a bug. A reviewed line is marked `// lootless-ignore <rule>: <reason>` on it or the line above; without a reason the comment does nothing. Walking directories, it skips `node_modules`, build output (`dist`, `build`, `coverage`, `out`), symbolic links, and files over 2MB; it is linear in file size. Lootless runs it on itself in CI.
