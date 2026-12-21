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
| Headers only proxies or frameworks should set (`x-middleware-subrequest`, `x-original-url`, method overrides, spoofed `X-Forwarded-*`) are stripped and logged; so is every header with an underscore (`X_Real_IP`), which PHP, WSGI, and Rack read as its dashed name | Next.js middleware bypass (CVE-2025-29927) |
| Path manipulation is rejected, not normalized: `..%2f`, `%2e%2e`, `..;/`, `//`, `\`, NUL | Path-confusion auth bypasses in Spring, Tomcat, and proxies |
| Prototype-pollution keys (`__proto__`, `constructor`, `prototype`) in JSON bodies, form bodies, and query strings, on every method; JSON nested deeper than 64 levels; compressed request bodies (Shield cannot inspect them) | qs / body parser pollution, deep-nesting DoS |
| `Content-Length` together with `Transfer-Encoding`, unknown methods, protocol upgrades | Request smuggling |
| Cross-site state-changing requests (Origin, Fetch Metadata), unknown Host headers, oversized bodies, floods | CSRF, DNS rebinding, resource exhaustion |

And on the way back: upstream 5xx bodies are replaced (no stack traces or SQL errors), `Server` and `X-Powered-By` are removed, `nosniff`, `X-Frame-Options`, `Referrer-Policy`, and HSTS are added when the app does not set them, and cookies get `SameSite=Lax` (and `Secure` over https) when missing.

Limits: Shield is a filter, not isolation. A vulnerability whose request looks normal (an IDOR, a logic bug, an SQL injection in an ordinary parameter) still reaches the app. WebSocket upgrades are refused for now. The rate limiter is per process unless it is given a shared store ([RATE_LIMITS.md](RATE_LIMITS.md)), and counts an IPv6 client by its /64 (whichever way the proxy writes the address), as the app's limiter does. Measured cost on one core: Shield's own checks are about 4% of its CPU time; the extra proxy hop adds about 3ms p50 and tops out near 6,000 req/s per process, so run several workers (`listen.workers`, or `serveCluster` from `lootless/cluster`) for more.
