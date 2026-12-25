# Security Policy

Lootless is a security project, so we take reports seriously and handle them quickly.

## Reporting a vulnerability

**Please do not open a public issue for security problems.**

Use GitHub's private vulnerability reporting:
**Security → Advisories → Report a vulnerability** on this repository.

Please include:
- the affected version or commit,
- the component involved (framework / `wasm` tier / `pool` process tier / `cells` cell tier / sandbox host / Shield / Vault),
- a minimal reproduction (an attack test in the style of `test/attack-suite.js` is ideal),
- what an attacker gains (data of another user? a secret? DoS of other users?).

## What we consider a vulnerability

Lootless makes specific claims. Breaking any of them is in scope:

1. **Isolation:** code running inside a sandbox (wasm, process, or cell) obtains data, capabilities, or secrets beyond the capability of the request it is processing, or affects another user's sandbox. This includes payloads that persist in a `fresh` sandbox or a transformer, or that escape a transformer's lack of capability.
2. **Capability forgery:** a sandbox makes the broker act outside the scope of its signed capability (other user, other op, expired token, replay beyond limits).
3. **Escape:** code in a cell reaches process-wide APIs that `src/isolation/seal.js` is meant to block, or code in any sandbox reads files, spawns processes, or reads environment secrets.
4. **Shield:** a request shape Shield documents as blocked reaches the upstream app, or Shield leaks what it documents as hidden.
5. **Vault:** a value sealed by Vault can be read, or opened as another user, record, or field, without the deployment key; or a broker op's scoped vault opens another user's values; or the key server hands out a key to anyone, or serves values beyond its configured limits; or a write-only value can be opened without its recipient's private key.
6. **Secure defaults:** a framework default allows XSS, CSRF, injection, path traversal, open redirect, host header attacks, or fails open on bad configuration.
7. **Lockdown:** after `app.listen()` (or `lockdown()`), a request adds a property to a built-in prototype or loads code from a non-file URL; with `strict: true`, a request reaches a step strict documents as refused; or `lootless-start` lets the app do what its flags refuse.
8. **Egress:** after `app.listen()` in production (or `guardEgress()`, or from the first line under `lootless-start` with a policy file), the main thread, or a worker thread [docs/EGRESS.md](docs/EGRESS.md) documents as guarded, opens a TCP connection or sends a UDP datagram to an address egress documents as refused (metadata and link-local addresses in any spelling, or anything outside `egress.allow`), including through DNS resolution or rebinding. Workers created before the guard without `lootless-start`, child processes, and destinations behind an HTTP proxy are documented as not covered.

### Known limitations (not vulnerabilities, documented in [docs/ISOLATION.md](docs/ISOLATION.md#what-isolation-does-not-cover))
- Outbound network access from sandboxes (on Node 22 and 24; Node 26 refuses it, as a layer), and off-heap memory limits for the process tier, require the OS layer (see [docs/ISOLATION.md](docs/ISOLATION.md#production-a-sandbox-host-without-a-network)). Bypasses of the documented OS-layer recipe **are** in scope.
- The cell tier shares a process per shard; V8 engine bugs and Spectre-class side channels are a documented residual risk of that tier.
- A second-order payload in a route that is neither `fresh` nor a transformer can reuse the victim's later capabilities (demonstrated by a control test in `test/attack-suite.js`).
- The Node permission model is not a security boundary; local isolation is a defense-in-depth layer. The supported production boundary is the remote sandbox host container.

## Response

- Acknowledgement within 3 days.
- A fix or mitigation plan within 14 days for high-severity issues.
- Every fixed vulnerability gets a regression test that reproduces the attack, so the same class cannot quietly return ("patch → bypass → re-patch" was the most common failure pattern in our research).
- We credit reporters in the advisory unless you prefer otherwise.

## Supported versions

Lootless is pre-1.0. Only the latest release receives security fixes.

