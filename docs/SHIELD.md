# Shield: put Lootless in front of an existing app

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
| Headers only proxies or frameworks should set (`x-middleware-subrequest`, `x-original-url`, `Proxy`, `X-Accel-*`, `X-Sendfile-Type`, method overrides, and, unless `trustProxy` is set, `X-Forwarded-*` and the headers in which a login proxy names the user: `Remote-User`, `X-Forwarded-User`, `X-Auth-Request-*`, `X-MS-Client-Principal`, and the like) are stripped and logged; so is every header whose name has other characters than letters, digits, and dashes (`X_Real_IP`), which PHP, WSGI, and Rack read as its dashed name | Next.js middleware bypass (CVE-2025-29927) |
| Path manipulation is rejected, not normalized: `..%2f`, `%2e%2e`, `..;/`, `//`, `\`, NUL | Path-confusion auth bypasses in Spring, Tomcat, and proxies |
| Prototype-pollution keys (`__proto__`, `constructor`, `prototype`) in JSON bodies, form bodies, and query strings, on every method, also when `Content-Type` is missing or says something else but the body starts as JSON does; JSON nested deeper than 64 levels; compressed request bodies (Shield cannot inspect them) | qs / body parser pollution, deep-nesting DoS |
| `Content-Length` together with `Transfer-Encoding`, more than one `Host`, unknown methods, protocol upgrades | Request smuggling |
| Cross-site state-changing requests (Origin, Fetch Metadata), unknown Host headers, oversized bodies, floods | CSRF, DNS rebinding, resource exhaustion |

## Route schemas

Declare what a route of the app takes, and Shield refuses the rest before the app sees it: a field nobody expected (`isAdmin: true`, mass assignment), an object where the app expects a string (`{"password": {"$ne": null}}`), a value out of range.

```js
import { createShield, s } from 'lootless/shield';

createShield({
  upstream: 'http://127.0.0.1:3000',
  allowedHosts: ['example.com'],
  routes: {
    'POST /api/users': { body: { name: s.string({ max: 100 }), age: s.int({ min: 0, max: 150 }).optional() } },
    'GET /api/users/:id': { params: { id: s.uuid() }, query: { full: s.boolean().optional() } },
    'POST /avatar': { body: 'any' },          // not checked: an upload, or a type Shield does not read
  },
  routesMode: 'report',                       // log what would be refused; remove it to refuse
});
```

In `shield.json` a schema is an object with a `type`: `string` (`min`, `max`, `pattern`, which must match the whole value), `int` and `number` (`min`, `max`), `boolean`, `email`, `uuid`, `enum` (`values`), `array` (`items`, `min`, `max`), `object` (`fields`), each with `"optional": true` if it may be missing:

```json
{ "routes": { "POST /api/users": { "body": { "name": { "type": "string", "max": 100 }, "role": { "type": "enum", "values": ["user", "editor"], "optional": true } } } } }
```

Start with `routesMode: 'report'` and read the `schema_rejected` and `undeclared_route` events: they name the route and the field, never the value.

- **Refused, not repaired.** A request goes on byte for byte, or not at all. Values are checked as sent (a string is not trimmed first). An optional parameter of a query or form may be empty (`age=`), as a form sends a blank field.
- **One spelling.** Frameworks route `/API/users`, `/users/`, `/users.json`, `/%75sers`, and `/index.php/users` to `/users`, each some of them. Shield does not guess which: on a declared path, only the path as declared passes, and the others are refused (`undeclared_route`, "another spelling of"). Declare the last slash if the app has one (`/users/`, as Django does).
- **A declared path takes its declared methods only** (405 otherwise; `HEAD` goes with `GET`; `OPTIONS` passes without a body and with a query that some declared method takes), and no `_method` parameter. A path is the most specific one that matches: `/users/me` before `/users/:id` before `/users/*`. An app that registers `/users/:id` first routes differently: declare the paths as it does. A broad path such as `/:page` needs every method the app takes there.
- **Undeclared paths pass** as before, unless `onlyDeclared: true` (404). Set it once every route is declared: a route you forgot is otherwise not checked, and nothing says so.
- **Undeclared query parameters** pass when their names are plain (`utm_source`) and none reads like a declared one (`ID`, `user-name` for `user_name`). Names such as `id[$ne]`, `[page]`, and `filter.page` do not. On a route with a declared `body`, no undeclared query parameter passes: PHP, Laravel, Rails, Go, and Flask read the query as more fields of the body.
- **Undeclared fields** are refused in bodies. `s.object({ ... }, { unknown: 'strip' })`, or `"unknown": "strip"`, lets them pass to the app, so mass assignment is the app's to prevent again.
- **A route without `body` takes none.** With one, it takes JSON and forms in UTF-8, without a JSON key twice in one object, `;` in a form, or broken percent-encoding.
- **`body: 'any'` is not checked against a schema.** Multipart needs it. Its path, query, and method still are, and a form, JSON, plain text, or a body whose type is missing or unclear has no `_method` either; but Shield does not look for `_method` inside multipart: behind Rails or Laravel, such a route can be made to run the `PUT`, `PATCH`, or `DELETE` handler of the same path.

A schema is as good as its match with the app: if the app reads a parameter that the route does not declare, nothing checks it. The rules above come from sending such requests to Express, Fastify, Flask, Go, PHP, Laravel, Rails, and ASP.NET Core. [`test/compat/shield-fuzz.test.js`](../test/compat/shield-fuzz.test.js) sends random variations to Express in CI, and fails when Shield passes one that Express reads as something else. Next.js reaches pages by more paths (`/_next/data/...`) than these rules know: use `onlyDeclared` there.

## Responses and limits

On the way back, upstream 5xx bodies are replaced (no stack traces or SQL errors), `Server` and `X-Powered-By` are removed, `nosniff`, `X-Frame-Options`, `Referrer-Policy`, and HSTS are added when the app does not set them, and cookies get `SameSite=Lax` (and `Secure` over https) when missing.

One client has at most 64 requests at the app at once (`limits.concurrent`): its others wait behind them for up to 10 seconds. Shield opens at most 256 connections to the app, and while they run short a client gets at most half of those that are left, so that one that comes later still finds some; with a `limits.concurrent` of your own, a client gets what you set. Without a rate limit (`rateLimit: false`) there is no such share unless you set it. Many addresses together can still take all there are: a request that finds no connection for 10 seconds gets 503. Bodies up to 64 KB, and those Shield checks, are read in full before the app sees the request; longer ones are streamed, over at most 128 of the connections, so uploads that stall leave the rest to the others. A client that stops reading its response loses the connection after about five minutes.

Limits: Shield is a filter, not isolation. It does not look inside multipart bodies, so a parser there must drop `__proto__` itself. A vulnerability whose request looks normal (an IDOR, a logic bug, an SQL injection in an ordinary parameter) still reaches the app. WebSocket upgrades are refused for now. The rate limiter is per process unless it is given a shared store ([RATE_LIMITS.md](RATE_LIMITS.md)), and counts an IPv6 client by its /64 (whichever way the proxy writes the address), as the app's limiter does. Measured cost on one core: Shield's own checks are about 4% of its CPU time; the extra proxy hop adds about 3ms p50 and tops out near 6,000 req/s per process, so run several workers (`listen.workers`, or `serveCluster` from `lootless/cluster`) for more.
