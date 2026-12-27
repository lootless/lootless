# Adopting Lootless in an existing app

You do not have to rewrite an app to use Lootless. This guide adds its protections to an app you already run, one step at a time. Each step ships on its own, and each later step refuses more. Nothing here needs `createApp`: the app stays on Express, Fastify, Koa, or whatever it uses. (To move an app onto Lootless's own framework instead, see [MIGRATION.md](MIGRATION.md).)

[`examples/express-cjs`](../examples/express-cjs) is an ordinary Express 5 app in CommonJS, with ejs views and a folder it writes to. It goes through every step below, and [its test](../examples/express-cjs/test/adopt.test.js) runs each step in CI, so what this guide says is checked on every change. For Next.js there is [a section of its own](#nextjs).

| Step | What you change | What it refuses | Can it break the app? |
|---|---|---|---|
| 1. Shield in front | how traffic reaches the app | malformed and hostile requests, before the app sees them | only requests that should not have reached it |
| 2. Find what would be refused | one line of code, plus a check in CI | nothing yet: it reports | no |
| 3. `lootless-start` and a policy | the start command, and `lootless.policy.json` | eval and `Function`, processes, addons, writes and reads outside what the policy lists | yes, until the policy lists what the app needs: do this in development first |
| 4. Record the lock | `lootless.codegen.lock`, committed | (prepares step 5) | no |
| 5. Enforce | `NODE_ENV=production` | all of the above, and generated code that was never recorded | only code the app never ran while recording |

Requirements: Node 22.19 or later (or 24 or later), and `npm install lootless`. Lootless has no dependencies. One exception: on Node 22.19 to 22.22, a CommonJS app that requires Lootless fails to start once the policy names packages under `allow.codeGeneration` (steps 3 to 5), because of a Node bug fixed in 22.23. `lootless-start` warns about it. Use Node 22.23 or later, or 24.

## 1. Put Shield in front

Shield is a reverse proxy. The app keeps listening on localhost, and Shield takes the public port:

```json
{
  "listen": { "port": 8080, "host": "0.0.0.0" },
  "upstream": "http://127.0.0.1:3000",
  "allowedHosts": ["example.com"]
}
```

```sh
npx lootless-shield shield.json
```

`allowedHosts` lists the `Host` headers the app answers to. Include the port when it is not 80 or 443 (`localhost:8080` while trying it out). Behind a load balancer that sets `X-Forwarded-*`, add `"trustProxy": true`. Behind Shield, every request reaches the app from 127.0.0.1; Shield replaces `X-Forwarded-For` with the client it saw, so let the app trust that header from loopback (Express: `app.set('trust proxy', 'loopback')`), or a per-client rate limit becomes one limit for everyone.

What it refuses: headers that only proxies should set, path tricks (`..%2f`, `;`, `//`), prototype-pollution keys in bodies and query strings, request smuggling, cross-site state-changing requests, and unknown hosts. On the way back it hides 5xx bodies and adds security headers the app does not set. The full list is in the [Shield docs](SHIELD.md#shield-put-lootless-in-front-of-an-existing-app). Shield is a filter, not isolation: a request that looks normal (an IDOR, an SQL injection in an ordinary parameter) still reaches the app. The steps below are about what such a request can do once it gets in.

## 2. Find what would be refused, without refusing it

**In your source.** `lootless-check` finds the usual steps from a bug to code execution: `eval`, `new Function`, `exec` of a built string, SQL built with `+`, `require()` of a variable, lodash's `_.template`. Run it in CI:

```sh
npx lootless-check src        # exit 1 on findings
```

Fix what it finds, or mark a reviewed line with `// lootless-ignore <rule>: <reason>`. An app with many findings can start by failing only new ones: on a pull request, `--since origin/main` reports only the findings the change brings in ([below](#keep-widening-reviewed)), and counts the rest.

**At run time.** Call `lockdown()` after the app has required its modules, before it listens. In development it only reports. In production it refuses:

```js
const { lockdown } = require('lootless');   // or import { lockdown } from 'lootless'
// ... require express, routes, and the rest
lockdown({ mode: process.env.NODE_ENV === 'production' ? 'enforce' : 'report' });
app.listen(3000, '127.0.0.1');
```

It reports on stderr what it would refuse: loading code from `data:` or `http:` URLs or from writable folders, compiling strings as modules, and workers made from strings. Prototype pollution is refused in report mode too, since no app needs it: nothing can be added to `Object.prototype`, `Array.prototype`, or Node's built-in prototypes. If a library breaks on that, it was writing to a built-in prototype. Report it to the library. Overriding a method on your own objects still works.

Run the app and its tests in development, and read what lockdown reports. In the example, it reports nothing.

## 3. Run under `lootless-start`, and write the policy

`lootless-start` runs the app under Node's permission model and V8 flags, so that Node and V8 refuse what JavaScript could work around: turning strings into code (`eval`, `new Function`), starting processes or workers, native addons, writing anywhere, and reading outside the project.

```sh
npx lootless-start app.js
```

It also checks each request before the framework sees it, and says on stderr which ones have two readings or carry forged internal headers. It only reports until the policy says `"gate": { "mode": "enforce" }` ([what it checks](LOCKDOWN.md#requests-checked-before-the-app-gate)).

In development, most apps meet a refusal right away. Each one names what the app needs. A template engine that compiles at run time, for example:

```
[lootless] code generation from strings is refused: ejs called Function
  fix: if ejs compiles templates, schemas, or routes, name it in lootless.policy.json: "allow": { "codeGeneration": [{ "package": "ejs", "reason": "..." }] }
       then record what it generates: npx lootless-start --codegen record app.js
       ...
```

A write is refused by Node itself, with `code: 'ERR_ACCESS_DENIED'`, `permission: 'FileSystemWrite'`, and the path as `resource`. Node's message says to use `--allow-fs-write`. Under `lootless-start`, add the folder to `allow.write` instead. A read outside the project root (`permission: 'FileSystemRead'`) goes in `allow.read`.

Every exception goes in `lootless.policy.json`, at the project root, each with a reason. The example needs two:

```json
{
  "version": 1,
  "allow": {
    "write": [{ "path": "./data", "reason": "notes are stored in data/notes.json" }],
    "codeGeneration": [{ "package": "ejs", "reason": "res.render compiles the views at run time" }]
  }
}
```

The other entries are `read`, `addons` (a native addon refusal names the package), `childProcess`, `worker`, and `proto`. [docs/LOCKDOWN.md](LOCKDOWN.md#the-policy-file-lootlesspolicyjson) describes each one. Review a change to this file like a change to code: it is the list of what the app may do beyond the defaults.

**Before you add `codeGeneration`,** check whether the code can be generated ahead of time instead. Then no package needs the exception, and the whole process refuses code generation:

- `npx lootless-build views` compiles ejs, pug, handlebars, and nunjucks templates into a module that `app.engine()` takes ([docs/LOCKDOWN.md](LOCKDOWN.md#templates-compiled-ahead-of-time-lootless-build)).
- Ajv and fastify can compile their schemas ahead of time (standalone code).

Routers and drivers that build functions from what they are given at run time (fastify's `find-my-way`, better-sqlite3) need the policy.

**Or learn it from your tests.** Rather than meeting refusals one by one, run the app's tests through `lootless-start --learn` (in development or CI, never with `NODE_ENV=production`):

```sh
npx lootless-start --learn test/run.js      # or the entry your tests start
```

The app runs without the permission model or the refusal of code from strings, and what it uses is written to `lootless.policy.proposed.json`: folders it wrote, files it read outside the project, native addons, packages that turned strings into code, child processes, workers, `__proto__`, and the destinations it connected to. Each entry has a `TODO` reason (which the policy refuses until you write one) and, under `evidence`, where it came from. An entry used after the app accepted its first connection is marked: a path or a destination a request chose belongs in no policy. Folders that hold the app's code, the project root, and its configuration are never proposed as writable. Nothing is applied: copy what the app needs into `lootless.policy.json`.

## 4. Record the lock

A package under `allow.codeGeneration` may compile only source the app recorded, and so may any code that compiles a string with `vm` (a package that must compile what it cannot record goes in `allow.vm`; see [LOCKDOWN.md](LOCKDOWN.md#vm-recorded-code-only-or-allowvm)). A template engine generates the same source from the same template, so record it while the app runs through its pages:

```sh
npx lootless-start --codegen record app.js
# open every page, or run the end-to-end tests against it; then stop it (Ctrl+C)
```

On exit, the new sources are added to `lootless.codegen.lock`, next to the policy. Review the change and commit the file. A template an attacker injects is a source that was never recorded. In enforce mode it is refused before it becomes code: the example's test renders `<%= global.process.env.SECRET %>` and gets a refusal, not the secret.

The lock is the same on every operating system: a source can contain the template's path, and both the project root and the separators below it are replaced before hashing, so a lock recorded on a Windows laptop holds on a Linux server (pug's sources are the exception: record those on the OS you deploy to). A lock of version 1 (Lootless before 0.11) hashed the separators as they were: the app refuses to start with it, and `--codegen record` records it again. If you are not sure the tests cover every page, run the app in staging with `--codegen report`: it allows unrecorded sources and logs each one, and you record what it found. With `NODE_ENV=production`, `record` and `report` are refused: production runs only what was recorded and reviewed.

## 5. Enforce

```json
"scripts": { "start": "NODE_ENV=production lootless-start app.js" }
```

(On Windows, set `NODE_ENV` in the environment rather than in the script.)

Before the first start there, run `npx lootless-doctor --connect app.js` in the same image, as the same user: it checks the Node version, the policy, the lock, and that the destinations in `allow.egress` answer, and says what each finding means ([more](LOCKDOWN.md#is-it-set-up-lootless-doctor)).

From here, in production:

- V8 refuses eval and `Function` everywhere but the packages the policy names, and those packages compile only what the lock holds.
- Node refuses processes, workers, addons, writes, and reads beyond the policy.
- `lockdown()` refuses prototype pollution and code loaded from URLs or writable folders.
- Shield filters requests before they arrive.

When you add a template or a page, run step 4 again in development. The lock's diff then shows the new sources in the pull request.

Each step can be undone on its own: drop `lootless-start` from the start command, remove the `lockdown()` call, or route traffic around Shield.

## Next.js

[`examples/nextjs`](../examples/nextjs) is a Next.js 16 app that goes through these steps, and its test runs them in CI.

**Shield** (step 1) needs nothing from the app: pages, navigation between them, server actions, and route handlers work through it.

**`lootless-start`** (steps 3 to 5) runs the standalone build:

1. Set `output: 'standalone'` in `next.config`. `next start` is not supported: it looks for lockfiles above the project, which the permission model refuses.
2. Copy `.next/standalone`, `.next/static`, `public`, and the policy into one folder outside the project, as you would for a server or a container image ([`scripts/bundle.mjs`](../examples/nextjs/scripts/bundle.mjs)). That folder is the project `lootless-start` sees, so the policy belongs next to `server.js`. Install Lootless on the server on its own (`npm install -g lootless`): the standalone build holds only what the app imports. Set `HOSTNAME=127.0.0.1` when Shield is in front.
3. The policy names `next` and the folder of its cache:

   ```json
   {
     "version": 1,
     "allow": {
       "write": [{ "path": "./.next/cache", "reason": "Next.js keeps the data it caches there" }],
       "codeGeneration": [{ "package": "next", "reason": "its server compiles the build's manifests" }]
     },
     "gate": { "mode": "enforce" }
   }
   ```

4. Record the lock there: `lootless-start --codegen record server.js`, and open every page, since Next.js compiles a page's manifest when it is first asked for. **Record again after each change to the app:** the manifests name the build's files. The same source gives the same lock. In a pipeline, do it after the build, with the end-to-end tests, and review the change to the lock before it goes out.

What does not work under `lootless-start`:

- **Image optimization.** The optimizer decodes images with native code in the app's process, or in a worker, which are refused; an image is then sent as it is, or the request can hold the server up. Set `images: { unoptimized: true }`, or have a CDN do it with a custom `loader`.
- **`next dev` and `next build`.** They compile code and start processes: run them without `lootless-start`.
- Packages the app itself uses may need entries of their own, as in any app.

[Isolation](ISOLATION.md) and `createApp` are not made for use inside Next.js. An API that handles the riskiest input can run beside it as a Lootless app.

## Keep widening reviewed

From here on, the policy and the lock are the list of what the app may do beyond the defaults. A pull request that adds a folder, a package, or recorded code widens it. That is often right, but it should never pass unread. Two pieces make sure it is read:

**An owner for the two files.** In `.github/CODEOWNERS`, with branch protection that requires a code owner's review:

```
/lootless.policy.json   @your-org/security-reviewers
/lootless.codegen.lock  @your-org/security-reviewers
/lootless.codegen.sources/  @your-org/security-reviewers
/.github/  @your-org/security-reviewers
```

`.github/` is in the list because `CODEOWNERS` and the workflow that runs `lootless-check` live there: without an owner, a pull request could take either away.

Commit `lootless.codegen.sources/` with the lock: it holds each recorded source as text (`--codegen record` writes it), which is what a reviewer reads, and give it the same code owners.

**What changed, in words, on the pull request.** `lootless-check --since` compares both files with the base branch, from where the pull request started (the merge base), so what the base branch did since is not counted. It lists each widening (`may write to ./tmp (reason: ...)`, `pug: 3 new sources`), each reason that changed, and what was narrowed. `--markdown` writes it for the pull request's summary:

```yaml
# .github/workflows/lootless.yml
name: lootless
on: pull_request
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4          # pin actions by commit SHA
        with:
          fetch-depth: 0                   # --since needs the base branch's history
          persist-credentials: false
      - uses: actions/setup-node@v4
        with:
          node-version: 24
      - run: npm ci --ignore-scripts
      - run: npx lootless-check --since "origin/$GITHUB_BASE_REF" --markdown src >> "$GITHUB_STEP_SUMMARY"
```

The step fails on findings the pull request brings into `src`: in a line it changed, in the arguments of a call it changed, through an import it changed, or in a new file. Findings already on the base branch are counted, not reported, so an app can adopt the check before fixing them all; run `lootless-check src` without `--since` to see them. Widening alone does not fail it. Add `--fail-on-widening` if there is no code owner to require, so that a person has to look before the check passes.

## Further

- [Egress](EGRESS.md#egress-where-the-app-may-connect): `guardEgress({ mode: process.env.NODE_ENV === 'production' ? 'enforce' : 'report' })`, called next to `lockdown()`, refuses cloud metadata addresses (SSRF) when enforced (under `lootless-start` with a policy file, this is in place from the app's first line), and with `allow.egress` in the policy (`{ "to": "api.stripe.com:443", "reason": "payments" }`), every destination not listed. In report mode it only logs what it would refuse: that is the list to write.
- [Secrets](SECRETS.md#secrets-tripwires-on-responses-and-logs): tripwires that block a response or a log line containing the app's secrets.
- [Isolation](ISOLATION.md#isolation-experimental-limit-what-a-breach-can-reach): run the most exposed handlers where a breach cannot reach other users' data. This one asks for code changes.
