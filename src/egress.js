// Egress: control where the main process may connect (server-side request forgery).
//
// SSRF turns the app into a client the attacker steers: a URL from input (a webhook, an avatar URL, a PDF renderer) is
// pointed at the cloud metadata service (169.254.169.254 hands out the machine's credentials) or at internal services.
// Outbound TCP connections of the main thread, whatever the client (fetch, http.request, axios, got, WebSocket, a database
// driver), go through net.Socket.prototype.connect: egress checks the destination there. Not covered: worker threads
// (each has its own net), child processes (a headless browser, curl, ImageMagick), and the target behind an HTTP proxy
// (the proxy's address is what gets checked).
//
// The address checked is the one the socket connects to: host names are checked after DNS resolution, in the lookup
// the socket itself uses, so a name that resolves to a forbidden address (including DNS rebinding, and numeric forms
// such as 2852039166 or 0251.0376.0251.0376 that resolvers accept) is refused.
//
// Policy:
//   - always refused: cloud metadata and link-local addresses (169.254.0.0/16, fe80::/10, 100.100.100.200,
//     fd00:ec2::254, fd00:ec2::23, 168.63.129.16, and their IPv4-mapped, NAT64, IPv4-compatible, and 6to4 forms),
//     unless allowMetadata is set (cloud SDKs that take credentials from the instance) or an allow entry names the
//     exact address;
//   - with allow: everything not listed is refused (host names, *.domains, IPs, CIDR ranges, each with an optional port);
//   - Unix sockets and named pipes are not network egress and are not checked.
//
// When the app has a lootless.policy.json, the destinations come from it (allow.egress, allow.egressMetadata), each with
// a reason, and only from it: allow and allowMetadata given in code are refused, so that every exception is in the one
// reviewed file (src/policy.js).
import { withHint, SEE, FIX_LINE } from './hints.js';
import { parseEgressEntry } from './egress-entry.js';
import { appPolicy } from './policy.js';
import net from 'node:net';
import dns from 'node:dns';

const ALWAYS = new net.BlockList();
ALWAYS.addSubnet('169.254.0.0', 16, 'ipv4'); // link-local, AWS/GCP/Azure/OCI metadata
ALWAYS.addAddress('100.100.100.200', 'ipv4'); // Alibaba Cloud metadata
ALWAYS.addSubnet('fe80::', 10, 'ipv6');
ALWAYS.addAddress('fd00:ec2::254', 'ipv6'); // AWS IMDS over IPv6
ALWAYS.addAddress('fd00:ec2::23', 'ipv6'); // EKS Pod Identity over IPv6
ALWAYS.addAddress('168.63.129.16', 'ipv4'); // Azure WireServer
// 169.254.0.0/16 and 100.100.100.200 embedded in IPv6: NAT64 (64:ff9b::/96, and the local-use 64:ff9b:1::/48 whose
// embedding varies), IPv4-compatible (::a.b.c.d), and 6to4 (2002:a9fe::/32)
ALWAYS.addSubnet('64:ff9b::a9fe:0', 112, 'ipv6');
ALWAYS.addAddress('64:ff9b::6464:64c8', 'ipv6');
ALWAYS.addSubnet('64:ff9b:1::', 48, 'ipv6');
ALWAYS.addSubnet('::a9fe:0', 112, 'ipv6');
ALWAYS.addAddress('::6464:64c8', 'ipv6');
ALWAYS.addSubnet('2002:a9fe::', 32, 'ipv6');
ALWAYS.addAddress('2002:6464:64c8::', 'ipv6');

let state = null;

const family = (ip) => (net.isIPv6(ip) ? 'ipv6' : 'ipv4');
/** ::ffff:a.b.c.d (and its hex form) → a.b.c.d */
function unmap(ip) {
  if (!net.isIPv6(ip)) return ip;
  const m = /^::ffff:(?:(\d+\.\d+\.\d+\.\d+)|([0-9a-f]{1,4}):([0-9a-f]{1,4}))$/i.exec(ip);
  if (!m) return ip;
  if (m[1]) return m[1];
  const hi = parseInt(m[2], 16);
  const lo = parseInt(m[3], 16);
  return `${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`;
}

/** Allow entries: "api.example.com", "*.example.com", "db.internal:5432", "10.0.0.5", "10.0.0.0/8:5432", "[::1]:6379". */
function parseAllow(allow) {
  if (!Array.isArray(allow)) throw new TypeError('[lootless] egress.allow must be an array of host names, IPs, or CIDR ranges');
  const hosts = [];
  const ranges = [];
  for (const raw of allow) {
    let parsed;
    try {
      parsed = parseEgressEntry(raw);
    } catch (e) {
      throw new TypeError(`[lootless] egress.allow: ${e.message}`);
    }
    if (parsed.host) hosts.push(parsed.host);
    else ranges.push(parsed.range);
  }
  return { hosts, ranges };
}

function makePolicy(allow, allowMetadata) {
  const parsed = allow === undefined ? null : parseAllow(allow);
  const portOk = (entryPort, port) => entryPort === null || entryPort === port;
  const ipListed = (ip, port, exactOnly) => parsed?.ranges.some((r) => (!exactOnly || r.exact) && portOk(r.port, port) && (r.list.check(ip, family(ip)) || (ip !== unmap(ip) && r.list.check(unmap(ip), 'ipv4')))) ?? false;
  const hostListed = (host, port) => parsed?.hosts.some((h) => portOk(h.port, port) && (h.wildcard ? host.endsWith(`.${h.name}`) : host === h.name)) ?? false;
  const always = (ip) => ALWAYS.check(ip, family(ip)) || (ip !== unmap(ip) && ALWAYS.check(unmap(ip), 'ipv4'));
  return {
    /** Before DNS: a reason to refuse, or null. IP literals are decided here; names are decided per resolved address. */
    host(host, port) {
      const h = String(host).toLowerCase().replace(/\.$/, '');
      if (net.isIP(h)) return this.address(h, port, false);
      return null;
    },
    /** A resolved (or literal) address: a reason to refuse, or null. named: the host name was on the allow list. */
    address(ip, port, named) {
      if (always(ip)) {
        // a metadata address only with allowMetadata, or named exactly in allow
        if (allowMetadata || ipListed(ip, port, true)) return null;
        return 'a metadata or link-local address';
      }
      if (ipListed(ip, port, false)) return null;
      if (parsed && !named) return 'not on egress.allow';
      return null;
    },
    named(host, port) {
      return hostListed(String(host).toLowerCase().replace(/\.$/, ''), port);
    },
  };
}

/**
 * Check the outbound TCP connections of this thread from now on (not worker threads or child processes). mode 'enforce' refuses (the socket fails with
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
  const wanted = JSON.stringify({ allow: allow ?? null, allowMetadata, mode });
  if (state) {
    if (state !== wanted) throw new Error('[lootless] egress already guarded with other options');
    return;
  }
  const policy = makePolicy(allow, allowMetadata);

  // Callbacks run inside DNS callbacks: an exception there would crash the process
  const safely = (f, ...a) => {
    try {
      f(...a);
    } catch {
      /* a reporting failure must not take the process down */
    }
  };
  const refuse = (socket, info) => {
    safely(onRefused, info);
    const what = `${info.host}${info.address && info.address !== info.host ? ` (${info.address})` : ''}:${info.port}`;
    // the host comes from whatever the app tried to reach, possibly a request: the fix says to add it only if the app should
    const target = `${info.host}:${info.port}`;
    const add = policyFile ? `{ "to": "${target}", "reason": "..." } in allow.egress of ${POLICY_NAME}` : `egress: { allow: [..., '${target}'] } in createApp`;
    const fix =
      info.reason === 'not on egress.allow'
        ? `if the app should reach it: ${add}${FIX_LINE}if it came from a request (a URL to fetch, a webhook), this refusal is the SSRF defense working`
        : `if the app needs this address (cloud instance credentials): ${policyFile ? `name it exactly, ${add}, or "egressMetadata": { "reason": "..." } in allow` : `name it exactly in egress.allow ('${target}'), or egress: { allowMetadata: true }`}${FIX_LINE}these addresses hand out cloud credentials: the usual target of SSRF`;
    if (mode === 'report') {
      safely(log, withHint(`[lootless] egress (report mode): a connection to ${what} would be refused in enforce mode: ${info.reason}`, fix, SEE.egress));
      return null;
    }
    return Object.assign(new Error(withHint(`[lootless] egress: connection to ${what} refused (${info.reason})`, fix, SEE.egress)), { code: 'ERR_LOOTLESS_EGRESS' });
  };

  const connect = net.Socket.prototype.connect;
  Object.defineProperty(net.Socket.prototype, 'connect', {
    value: function (...args) {
      // net.connect() passes [options, callback] already normalized (marked with a symbol); keep that marking
      const normalized = Array.isArray(args[0]) ? args[0] : null;
      let options = normalized ? normalized[0] : args[0];
      let rest = null;
      if (options === null || typeof options !== 'object') {
        // connect(port[, host][, cb]) or connect(path[, cb])
        // a pipe or socket path, by net's own rule (isPipeName): '0x50', ' 80', or '8e1' are TCP ports
        if (typeof options === 'string' && !(Number(options) >= 0)) return connect.apply(this, args);
        const port = Number(options);
        const host = typeof args[1] === 'string' ? args[1] : 'localhost';
        const cb = args.find((a) => typeof a === 'function');
        options = { port, host };
        rest = cb ? [cb] : [];
      }
      // a pipe or Unix socket, by the same test net uses (http agents pass path: null for TCP)
      if (options.path) return connect.apply(this, args);
      const host = options.host ?? 'localhost';
      const port = Number(options.port);
      const literal = policy.host(host, port);
      if (literal) {
        const err = refuse(this, { host, address: host, port, reason: literal });
        if (err) {
          process.nextTick(() => this.destroy(err));
          return this;
        }
      }
      const named = policy.named(host, port);
      const inner = options.lookup ?? dns.lookup;
      const lookup = (hostname, opts, cb) => {
        if (typeof opts === 'function') {
          cb = opts;
          opts = {};
        }
        inner(hostname, opts, (err, address, fam) => {
          if (err) return cb(err, address, fam);
          const list = Array.isArray(address) ? address : [{ address, family: fam }];
          for (const a of list) {
            const reason = policy.address(a.address, port, named);
            if (!reason) continue;
            const refused = refuse(this, { host: hostname, address: a.address, port, reason });
            if (refused) return cb(refused);
          }
          cb(null, address, fam);
        });
      };
      // A copy: agents reuse one options object for every connection
      const guarded = { ...options, lookup };
      if (normalized) {
        const copy = normalized.slice();
        for (const sym of Object.getOwnPropertySymbols(normalized)) copy[sym] = normalized[sym];
        copy[0] = guarded;
        return connect.call(this, copy, ...args.slice(1));
      }
      return connect.call(this, guarded, ...(rest ?? args.slice(1)));
    },
    writable: false,
    configurable: false,
    enumerable: false,
  });
  state = wanted;
}

const POLICY_NAME = 'lootless.policy.json';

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

export function egressStatus() {
  return state ? JSON.parse(state) : null;
}
