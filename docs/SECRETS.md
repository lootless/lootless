# Secrets: tripwires on responses and logs

Most leaks of configuration end in a response or a log line: an error page with the environment, a debug endpoint left on, an injection that dumps `process.env`, a template that renders a config object. The app knows its secrets: its own key, environment variables named like secrets (`*PASSWORD*`, `*SECRET*`, `*TOKEN*`, `*_KEY`, ...; values of 16 characters or more; not names that say public, such as `*_PUBLISHABLE_KEY` or `*_SITE_KEY`), the password inside any URL-shaped variable (`DATABASE_URL`, `REDIS_URL`), and any it is given.

- A response whose body or headers contain one, raw or as `ctx.json()` and `html` escape it, base64 (at any offset in a larger blob), hex, URL- or JSON-escaped, is reported: `onSecurityEvent` receives `secret_leak` with the secret's name (never its value, and the request URL redacted).
- The app's log lines have them replaced with `[redacted]`: strings, errors (message, stack, string properties, causes), plain objects and arrays (a copy, six levels deep and 10,000 values at most for one log call, errors inside included; past that a value is logged as `[not inspected]`, not as it was; about 0.6µs for a request log object), and the classes that usually carry one: a `URL` or `URLSearchParams` with a secret becomes its redacted text, and `Map`, `Set`, and boxed strings are copied. Other class instances (a `Buffer`, a `Date`, the app's own) are passed as they are.
- With `block: true`, a response that carries a secret nobody can guess (the app's key, or `values`) is replaced with a bare 500, and the headers that carried it are dropped. Environment values are only reported, never blocked: blocking on a value that can be guessed turns any page that echoes input into an oracle (send candidates, watch for the 500), and blocking on names that look secret would break pages that show public keys.

```js
createApp({ secrets: { values: [webhookSigningSecret], block: true } });   // env: false skips the environment
```

On by default outside test (also for an app run in its own server with `createServer(app.handle)`, from its first request); `secrets: false` turns it off. Checking costs microseconds for ordinary responses; for large bodies it grows with the number of secrets (a 286KB body: about 0.3ms with a few, 3ms with 30). It is a tripwire for the plain leak, not a boundary: code an attacker already runs can encode or split a value, and streamed responses (static files) and Shield are not checked.
