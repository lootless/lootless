# Migrating an existing app to Lootless

This guide is about moving an app onto Lootless's own framework (`createApp`). To keep Express, Fastify, Next.js, or whatever the app uses, see [ADOPTING.md](ADOPTING.md).

Lootless is strict by default. Some of that strictness will break an existing app on day one. This guide lists every known friction point and says whether it is configurable, and how. Defaults that are part of the security model stay strict; they are marked **kept**.

## Query parameters

| Symptom | Behavior | What to do |
|---|---|---|
| `?utm_source=…`, `?fbclid=…`, `?gclid=…` on marketing links | Undeclared query keys are **dropped** before the handler runs (not rejected) | Nothing. Declare a key in `query` if the handler needs it |
| `?tag=a&tag=b` | Duplicates of a declared scalar key → 400 (HTTP parameter pollution) | Declare it as an array: `query: { tag: s.array(s.string()) }` |
| You want strict rejection of unknown query keys | — | `query: s.object({ … }, { unknown: 'reject' })` |

Request **bodies** still reject unknown fields (mass assignment). That is **kept**.

## Content Security Policy

Lootless sends a per-request nonce with `strict-dynamic`. Inline `<script>` without the nonce, inline event handlers (`onclick="…"`), and third-party loaders such as Google Tag Manager will not run as-is.

1. Start in report-only mode and collect violations:
   ```js
   createApp({ cspMode: 'report-only', csp: { 'report-uri': '/csp-report' }, … })
   ```
   The server logs a warning at startup while report-only is on.
2. Add `nonce="${ctx.nonce}"` to your own `<script>` tags. With `strict-dynamic`, scripts loaded by a nonced script are trusted too, which covers most tag managers once their bootstrap snippet carries the nonce.
3. Replace inline event handlers (`onclick="…"`) with `addEventListener` in a nonced script. There is no safe way to keep them.
4. Switch back to the default (`cspMode: 'enforce'`).

Individual directives can be overridden with the `csp` option (`false` removes a directive). Weakening `script-src` is possible but is your decision to make explicitly.

## Templates

Handlers cannot return raw strings, and `ctx.html()` only accepts `html` template output. This is **kept**: it is the main XSS guarantee.

If you render with EJS, Handlebars, or similar, and you trust that engine's escaping, wrap its output explicitly:

```js
import { unsafeRaw } from 'lootless';
app.get('/page', { public: true }, async (ctx) => unsafeRaw(await ejs.renderFile('page.ejs', data)));
```

`unsafeRaw` is grep-able on purpose. Prefer moving templates to `html` over time.

## Cookies across subdomains

By default, cookies use the `__Host-` prefix, which forbids a `Domain` attribute. That blocks cookie tossing from sibling subdomains, but it also means `app.example.com` and `api.example.com` cannot share a session.

```js
createApp({ allowedHosts: ['app.example.com', 'api.example.com'], cookieDomain: 'example.com', … })
```

With `cookieDomain`, cookies use the `__Secure-` prefix and `Domain=example.com`. Startup fails if any allowed host is outside that domain. The trade-off: **every subdomain of `example.com` must be trusted**, because any of them can now set those cookies.

## Paths

Paths containing `%2f`, `%5c`, `\`, null bytes, `..`, or `//` are rejected with 400 before routing. This is **kept**: parser differentials in path handling are one of the most common causes of authorization bypasses in recent framework CVEs. If old URLs depend on encoded slashes, redirect them at your proxy or CDN.

## Uploads and CORS

| Feature | Status |
|---|---|
| File uploads (multipart) | Supported per route with `upload: { types, ... }`. Use `ctx.files`; never build paths from `clientName`. Parse file contents in a transformer |
| CORS | Supported with `cors: { origins, credentials }`: exact origins only. A cross-origin SPA fetches the CSRF token from a GET endpoint and sends it in `x-csrf-token` |

## Express middleware (Passport and others)

Express middleware does not run on Lootless. Authentication is a single `authenticate(ctx)` function; most Passport strategies reduce to verifying a session cookie or a bearer token there.

If you cannot move an existing app, keep its framework and add Lootless's protections around it, one step at a time: [Shield](SHIELD.md), a reverse proxy in front of the app, then `lootless-start` with a policy. [ADOPTING.md](ADOPTING.md) has the steps.
