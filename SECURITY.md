# Security Policy

Lootless is a security project, so we take reports seriously and handle them quickly.

## Reporting a vulnerability

**Please do not open a public issue for security problems.**

Use GitHub's private vulnerability reporting:
**Security → Advisories → Report a vulnerability** on this repository.

Please include:
- the affected version or commit,
- the isolation tier involved (none / `pool` process tier / `cells` cell tier),
- a minimal reproduction (an attack test in the style of `test/attack-suite.js` is ideal),
- what an attacker gains (data of another user? a secret? DoS of other users?).

## What we consider a vulnerability

Lootless makes specific claims. Breaking any of them is in scope:

1. **Isolation:** code running inside a sandbox (process or cell) obtains data, capabilities, or secrets that belong to *another* user, or affects another user's sandbox.
2. **Capability forgery:** a sandbox makes the broker act outside the scope of its signed capability (other user, other op, expired token, replay beyond limits).
3. **Escape:** code in a cell reaches process-wide APIs that `src/isolation/seal.js` is meant to block, or code in any sandbox reads files, spawns processes, or reads environment secrets.
4. **Secure defaults:** a framework default allows XSS, CSRF, injection, path traversal, open redirect, host header attacks, or fails open on bad configuration.

### Known limitations (not vulnerabilities, documented in `docs/ARCHITECTURE.md`)
- Outbound network access from sandboxes, and off-heap memory limits for the process tier, require the OS layer (see `docs/ARCHITECTURE.md` §3.3, §3.6). Bypasses of the documented OS-layer recipe **are** in scope.
- The cell tier shares a process per shard; V8 engine bugs and Spectre-class side channels are a documented residual risk of that tier.

## Response

- Acknowledgement within 3 days.
- A fix or mitigation plan within 14 days for high-severity issues.
- Every fixed vulnerability gets a regression test that reproduces the attack, so the same class cannot quietly return ("patch → bypass → re-patch" was the most common failure pattern in our research).
- We credit reporters in the advisory unless you prefer otherwise.

## Supported versions

Lootless is pre-1.0. Only the latest release receives security fixes.

---

**한국어:** 보안 취약점은 공개 이슈로 올리지 말고, 이 저장소의 **Security → Advisories → Report a vulnerability**(GitHub 비공개 제보)로 알려 주세요. 범위와 대응 기준은 위와 같습니다.
