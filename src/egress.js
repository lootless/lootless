// Egress: control where the main process may connect (server-side request forgery).
//
// SSRF turns the app into a client the attacker steers: a URL from input (a webhook, an avatar URL, a PDF renderer) is
// pointed at the cloud metadata service (169.254.169.254 hands out the machine's credentials) or at internal services.
// Outbound TCP connections, whatever the client (fetch, http.request, axios, got, WebSocket, a database driver), go
// through net.Socket.prototype.connect: egress checks the destination there. Worker threads have a net of their own:
// a worker created after the guard gets it, with the same options, before its first line runs (below). Not covered:
// workers created before the guard, or from a Worker reference taken before it (under lootless-start with a policy, a
// worker is guarded from its first line in any case; the main thread's connect is fixed in place, Worker only once
// lockdown wraps it), child processes (a headless browser, curl, ImageMagick), and the target behind an HTTP proxy (the proxy's
// address is what gets checked).
//
// The address checked is the one the socket connects to: host names are checked after DNS resolution, in the lookup
// the socket itself uses, so a name that resolves to a forbidden address (including DNS rebinding, and numeric forms
// such as 2852039166 or 0251.0376.0251.0376 that resolvers accept) is refused.
//
// Policy:
//   - always refused: cloud metadata and link-local addresses (169.254.0.0/16, fe80::/10, 100.100.100.200,
//     fd00:ec2::254, fd00:ec2::23, fd20:ce::254, fd00:42::42, fd00:c1::a9fe:a9fe, 168.63.129.16, and their IPv4-mapped, NAT64, IPv4-compatible, and 6to4 forms),
//     unless allowMetadata is set (cloud SDKs that take credentials from the instance) or an allow entry names the
//     exact address;
//   - with allow: everything not listed is refused (host names, *.domains, IPs, CIDR ranges, each with an optional port);
//   - a *.domain entry does not reach private or loopback addresses (an exact name or an IP/CIDR entry does);
//   - UDP (dgram send and connect) is checked as TCP is;
//   - Unix sockets and named pipes are not network egress and are not checked.
//
// When the app has a lootless.policy.json, the destinations come from it (allow.egress, allow.egressMetadata), each with
// a reason, and only from it: allow and allowMetadata given in code are refused, so that every exception is in the one
// reviewed file (src/policy.js).
import { withHint, SEE } from './hints.js';
import { appPolicy } from './policy.js';
import { isMainThread } from 'node:worker_threads';
import { install, POLICY_NAME } from './egress-guard.js';

export { egressStatus, guardWorkerEgress } from './egress-guard.js';

/**
 * Check the outbound TCP and UDP connections of this thread and of worker threads created from now on (not child processes). mode 'enforce' refuses (the socket fails with
 * ERR_LOOTLESS_EGRESS), 'report' logs. onRefused({ host, address, port, reason }) is called either way.
 * Idempotent; a second call with other options throws.
 */
export function guardEgress({ allow, allowMetadata = false, mode = 'enforce', log = (line) => process.stderr.write(`${line}\n`), onRefused = () => {} } = {}) {
  if (typeof allowMetadata !== 'boolean') throw new TypeError('[lootless] egress.allowMetadata must be a boolean');
  if (mode !== 'enforce' && mode !== 'report') throw new TypeError("[lootless] egress mode must be 'enforce' or 'report'");
  const policyFile = egressInCode({ allow, allowMetadata });
  if (policyFile) {
    const declared = appPolicy();
    allow = declared.egress?.map((e) => e.to);
    allowMetadata = declared.egressMetadata !== null;
  }
  install({ allow, allowMetadata, mode, log, onRefused, policyFile });
}

/** lootless-start's preload, in the main thread: the policy's destinations from the app's first line. */
export function guardPolicyEgress({ allow, allowMetadata }) {
  if (!isMainThread) return;
  install({ allow: allow ?? undefined, allowMetadata, mode: 'enforce', log: (line) => process.stderr.write(`${line}\n`), onRefused: () => {}, policyFile: true, takeOver: true });
}

/**
 * Whether the app's destinations come from its policy: the policy file's path, or null without one. Throws when code
 * also gives them (allow, or allowMetadata: true), with the entries to write in the policy instead; createApp calls it
 * too, to report that with its other settings.
 */
export function egressInCode({ allow, allowMetadata }) {
  const declared = appPolicy();
  if (!declared) return null;
  if (allow !== undefined || allowMetadata === true) {
    const entries = Array.isArray(allow) ? allow.slice(0, 3).map((a) => `{ "to": ${JSON.stringify(String(a))}, "reason": "..." }`).join(', ') : '{ "to": "api.example.com:443", "reason": "..." }';
    const lines = [...(allow !== undefined ? [`"egress": [${entries}${Array.isArray(allow) && allow.length > 3 ? ', ...' : ''}]`] : []), ...(allowMetadata === true ? ['"egressMetadata": { "reason": "..." }'] : [])];
    throw Object.assign(new TypeError(withHint(`[lootless] egress: this app has ${declared.file}, so its destinations are declared there, each with a reason, not in code (egress.allow, egress.allowMetadata)`, `in "allow" of ${POLICY_NAME}: ${lines.join(', ')}; then remove them from the code`, SEE.egress)), { policyFix: lines, policyFile: declared.file });
  }
  return declared.file;
}
