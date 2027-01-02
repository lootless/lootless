// The egress guard itself: what src/egress.js (which says what it does, and reads the policy) installs in a thread.
//
// Apart from src/egress.js because worker threads load this part before their own first line, as CommonJS:
// src/egress-worker.cjs is generated from this file and what it imports (npm run build:egress-worker, see
// scripts/build-egress-worker.js; a test keeps it in step). What this file imports, every worker pays for, and must
// stay in the forms the generator reads.
import { withHint, SEE, FIX_LINE } from './hints.js';
import { parseEgressEntry } from './egress-entry.js';
import { ReflectApply } from './primordials-core.js';
import { carryEgress, replaceWorker, workersGuarded } from './worker-guard.js';
import net from 'node:net';
import dns from 'node:dns';
import dgram from 'node:dgram';
import { isMainThread } from 'node:worker_threads';
import { fileURLToPath } from 'node:url';
import nodeModule from 'node:module';
import { getSystemErrorMap } from 'node:util';

export const POLICY_NAME = 'lootless.policy.json';

const ALWAYS = new net.BlockList();
ALWAYS.addSubnet('169.254.0.0', 16, 'ipv4'); // link-local, AWS/GCP/Azure/OCI metadata
ALWAYS.addAddress('100.100.100.200', 'ipv4'); // Alibaba Cloud metadata
ALWAYS.addSubnet('fe80::', 10, 'ipv6');
ALWAYS.addAddress('fd00:ec2::254', 'ipv6'); // AWS IMDS over IPv6
ALWAYS.addAddress('fd00:ec2::23', 'ipv6'); // EKS Pod Identity over IPv6
ALWAYS.addAddress('fd20:ce::254', 'ipv6'); // Google Cloud, IPv6-only instances
ALWAYS.addAddress('fd00:42::42', 'ipv6'); // Scaleway (from cloud-init's documentation)
ALWAYS.addAddress('fd00:c1::a9fe:a9fe', 'ipv6'); // Oracle Cloud (not confirmed in its documentation; a private address)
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

// Private and loopback ranges: a *.domain entry does not reach them (whoever controls a subdomain controls where it
// resolves, and could point it at the app's own network); an exact name, chosen by the app's owner, and an IP or CIDR
// entry do
const PRIVATE = new net.BlockList();
PRIVATE.addSubnet('127.0.0.0', 8, 'ipv4');
PRIVATE.addSubnet('10.0.0.0', 8, 'ipv4');
PRIVATE.addSubnet('172.16.0.0', 12, 'ipv4');
PRIVATE.addSubnet('192.168.0.0', 16, 'ipv4');
PRIVATE.addSubnet('100.64.0.0', 10, 'ipv4'); // shared address space (carrier NAT, some cloud internals)
PRIVATE.addSubnet('0.0.0.0', 8, 'ipv4');
PRIVATE.addSubnet('198.18.0.0', 15, 'ipv4'); // benchmarking, used inside some networks
PRIVATE.addSubnet('192.0.0.0', 24, 'ipv4'); // protocol assignments (192.0.0.170: NAT64 discovery)
PRIVATE.addSubnet('224.0.0.0', 4, 'ipv4'); // multicast
PRIVATE.addSubnet('240.0.0.0', 4, 'ipv4'); // reserved, and 255.255.255.255 (broadcast)
PRIVATE.addAddress('::1', 'ipv6');
PRIVATE.addAddress('::', 'ipv6');
PRIVATE.addSubnet('fc00::', 7, 'ipv6');
PRIVATE.addSubnet('fec0::', 10, 'ipv6'); // site-local (deprecated, still routed by some)
PRIVATE.addSubnet('ff00::', 8, 'ipv6'); // multicast
PRIVATE.addSubnet('64:ff9b:1::', 48, 'ipv6'); // local-use NAT64: it translates to the operator's own IPv4

/** The eight 16-bit groups of an IPv6 address, or null. */
function groups(ip) {
  const [head, tail] = ip.split('::');
  const part = (x) => (x ? x.split(':') : []);
  let h = part(head);
  let t = tail === undefined ? [] : part(tail);
  const last = (tail === undefined ? h : t).at(-1);
  // a dotted IPv4 tail (::ffff:1.2.3.4) as two groups
  if (last && last.includes('.')) {
    const b = last.split('.').map(Number);
    const two = [((b[0] << 8) | b[1]).toString(16), ((b[2] << 8) | b[3]).toString(16)];
    if (tail === undefined) h = [...h.slice(0, -1), ...two];
    else t = [...t.slice(0, -1), ...two];
  }
  const fill = tail === undefined ? 0 : 8 - h.length - t.length;
  const all = [...h, ...Array(Math.max(0, fill)).fill('0'), ...t].map((x) => parseInt(x || '0', 16));
  return all.length === 8 && all.every((n) => n >= 0 && n <= 0xffff) ? all : null;
}

/**
 * The IPv4 address an IPv6 one carries, where the network reaches it through that IPv4: NAT64 (64:ff9b::/96),
 * IPv4-compatible (::/96), SIIT (::ffff:0:0/96), 6to4 (2002::/16), Teredo (2001::/32, the client's address), ISATAP
 * (an interface id of [0200:]0:5efe:a.b.c.d).
 */
function embeddedIPv4(ip) {
  if (!net.isIPv6(ip)) return null;
  const g = groups(ip.split('%')[0]);
  if (!g) return null;
  const v4 = (hi, lo) => `${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`;
  if (g[0] === 0x64 && g[1] === 0xff9b && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) return v4(g[6], g[7]);
  if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && (g[5] === 0 || g[5] === 0xffff)) return v4(g[6], g[7]);
  if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0xffff && g[5] === 0) return v4(g[6], g[7]);
  if ((g[4] === 0 || g[4] === 0x200) && g[5] === 0x5efe) return v4(g[6], g[7]); // ISATAP, under any prefix
  if (g[0] === 0x2002) return v4(g[1], g[2]);
  if (g[0] === 0x2001 && g[1] === 0) return v4(g[6] ^ 0xffff, g[7] ^ 0xffff);
  return null;
}

let state = null;
// In a worker whose guard came from its creator: that guard's options, on globalThis under a registered key, so that
// the copy of this module the app imports in the worker (the entry is another one) knows the guard is there.
const HERE = Symbol.for('lootless.egress.here');
const carriedHere = () => (isMainThread ? undefined : Object.getOwnPropertyDescriptor(globalThis, HERE)?.value);
// Callbacks run inside DNS callbacks: an exception there would crash the process
const safely = (f, ...a) => {
  try {
    f(...a);
  } catch {
    /* a reporting failure must not take the process down */
  }
};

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
  // 'exact', 'wildcard', or false: an exact entry wins over a wildcard that also matches
  const hostListed = (host, port) => {
    let kind = false;
    for (const h of parsed?.hosts ?? []) {
      if (!portOk(h.port, port)) continue;
      if (!h.wildcard && host === h.name) return 'exact';
      if (h.wildcard && host.endsWith(`.${h.name}`)) kind = 'wildcard';
    }
    return kind;
  };
  const isPrivate = (ip) => {
    if (PRIVATE.check(ip, family(ip)) || (ip !== unmap(ip) && PRIVATE.check(unmap(ip), 'ipv4'))) return true;
    const inner = embeddedIPv4(ip);
    return inner !== null && PRIVATE.check(inner, 'ipv4');
  };
  const always = (ip) => {
    if (ALWAYS.check(ip, family(ip)) || (ip !== unmap(ip) && ALWAYS.check(unmap(ip), 'ipv4'))) return true;
    // the same address inside IPv6, in every form a translator reaches it through (SIIT and Teredo included)
    const inner = embeddedIPv4(ip);
    return inner !== null && ALWAYS.check(inner, 'ipv4');
  };
  return {
    /** Before DNS: a reason to refuse, or null. IP literals are decided here; names are decided per resolved address. */
    host(host, port) {
      const h = String(host).toLowerCase().replace(/\.$/, '');
      if (net.isIP(h)) return this.address(h, port, false);
      return null;
    },
    /** A resolved (or literal) address: a reason to refuse, or null. named: how the host name was on the allow list. */
    address(ip, port, named) {
      if (always(ip)) {
        // a metadata address only with allowMetadata, or named exactly in allow
        if (allowMetadata || ipListed(ip, port, true)) return null;
        return 'a metadata or link-local address';
      }
      if (ipListed(ip, port, false)) return null;
      if (named === 'wildcard' && isPrivate(ip)) return 'a private or loopback address, reached through a *.domain entry';
      if (parsed && !named) return 'not on egress.allow';
      return null;
    },
    named(host, port) {
      return hostListed(String(host).toLowerCase().replace(/\.$/, ''), port);
    },
  };
}

// Set where lootless-start's preload installed the guard (takeOver): the app's own first call then sets how it reports
const ADOPT = Symbol.for('lootless.egress.adopt');

/**
 * takeOver: installed before the app, from the policy. The destinations are fixed; the first install() after it with
 * the same ones (listen(), guardEgress()) sets the mode, the log, and onRefused, as it would have without this one.
 */
export function install({ allow, allowMetadata, mode, log, onRefused, policyFile, takeOver = false }) {
  const destinations = JSON.stringify({ allow: allow ?? null, allowMetadata });
  const wanted = JSON.stringify({ allow: allow ?? null, allowMetadata, mode });
  // on globalThis: the app may import another copy of Lootless than lootless-start ran
  const adopt = Object.getOwnPropertyDescriptor(globalThis, ADOPT)?.value;
  if (adopt?.(destinations, { mode, log, onRefused })) {
    state = wanted;
    return;
  }
  const here = carriedHere();
  if (state ?? here) {
    if ((state ?? here) === wanted) return;
    // a worker keeps the guard its creator gave it: the app's own call in the worker (createApp().listen()) changes nothing
    if (here !== undefined) {
      safely(log, withHint('[lootless] egress: this worker keeps the egress guard of the thread that created it; the options given here are not applied', 'set egress options where the main thread sets them (createApp, or lootless.policy.json)', SEE.egress));
      return;
    }
    throw new Error('[lootless] egress already guarded with other options');
  }
  if (!workersCarriable()) throw new Error('[lootless] egress: worker_threads.Worker is fixed in place by something else, so workers could not be given the guard');
  const policy = makePolicy(allow, allowMetadata);

  const refuse = (socket, info) => {
    safely((i) => onRefused(i), info);
    const what = `${info.host}${info.address && info.address !== info.host ? ` (${info.address})` : ''}:${info.port}`;
    // the host comes from whatever the app tried to reach, possibly a request: the fix says to add it only if the app should
    const target = `${info.host}:${info.port}`;
    const add = policyFile ? `{ "to": "${target}", "reason": "..." } in allow.egress of ${POLICY_NAME}` : `egress: { allow: [..., '${target}'] } in createApp`;
    const fix =
      info.reason === 'a private or loopback address, reached through a *.domain entry'
        ? `if the app should reach ${info.address}: name the host exactly, or list the address ('${info.address}' or its range)${FIX_LINE}a name under a *.domain entry resolved to the app's own network: whoever controls that subdomain chooses where it points`
        : info.reason === 'not on egress.allow'
        ? `if the app should reach it: ${add}${FIX_LINE}if it came from a request (a URL to fetch, a webhook), this refusal is the SSRF defense working`
        : `if the app needs this address (cloud instance credentials): ${policyFile ? `name it exactly, ${add}, or "egressMetadata": { "reason": "..." } in allow` : `name it exactly in egress.allow ('${target}'), or egress: { allowMetadata: true }`}${FIX_LINE}these addresses hand out cloud credentials: the usual target of SSRF`;
    if (mode === 'report') {
      safely(log, withHint(`[lootless] egress (report mode): a connection to ${what} would be refused in enforce mode: ${info.reason}`, fix, SEE.egress));
      return null;
    }
    return Object.assign(new Error(withHint(`[lootless] egress: connection to ${what} refused (${info.reason})`, fix, SEE.egress)), { code: 'ERR_LOOTLESS_EGRESS' });
  };

  // What was checked by name (or reported), as "address port": the handle below sees addresses only. An address reached
  // through a listed name is that destination, whoever connects to it.
  const passed = new Set();
  const pass = (address, port) => {
    const key = `${address} ${port}`;
    passed.delete(key);
    passed.add(key);
    if (passed.size > 10_000) passed.delete(passed.values().next().value);
  };
  const connect = net.Socket.prototype.connect;
  const allowed = (address, port, startedAs) => {
    if (passed.has(`${address} ${port}`)) return true;
    // a connection that was looking up its name when the guard came in: checked as that name
    const named = startedAs !== null && policy.host(startedAs, port) === null && policy.named(startedAs, port);
    const reason = policy.address(address, port, named);
    if (reason === null) return true;
    const err = refuse(null, { host: startedAs ?? address, address, port, reason });
    // the socket only gets the system's EACCES: what it means goes to the log
    if (err) safely(log, err.message);
    return err === null;
  };
  guardHandle(connect, allowed);
  Object.defineProperty(net.Socket.prototype, 'connect', {
    value: function (...args) {
      // net.connect() passes [options, callback] already normalized (marked with a symbol); keep that marking
      // Arguments read as Node's lib/net.js reads them (normalizeArgs, then lookupAndConnect's checks); a call Node
      // refuses (no port, a bad port, a host with a NUL, a lookup that is not a function) goes to Node as it is, so it
      // throws what it throws. Node's own net tests run against this guard (test/node-conformance).
      const normalized = Array.isArray(args[0]) ? args[0] : null;
      if (!normalized && args.length === 0) return ReflectApply(connect, this, args);
      let options = normalized ? normalized[0] : args[0];
      let rest = null;
      if (options === null || typeof options !== 'object') {
        // connect(port[, host][, cb]) or connect(path[, cb])
        // a pipe or socket path, by net's own rule (isPipeName): '0x50', ' 80', or '8e1' are TCP ports
        if (typeof options === 'string' && !(Number(options) >= 0)) return ReflectApply(connect, this, args);
        const last = args[args.length - 1];
        options = { port: options, ...(args.length > 1 && typeof args[1] === 'string' ? { host: args[1] } : {}) };
        rest = typeof last === 'function' ? [last] : [];
      }
      // read once: a getter could name one host to the check and another to Node
      options = { ...options };
      // a pipe or Unix socket, by the same test net uses (http agents pass path: null for TCP)
      if (options.path) return ReflectApply(connect, this, args);
      const validPort = (p) => (typeof p === 'number' || (typeof p === 'string' && p.trim().length > 0)) && +p === +p >>> 0 && +p <= 0xffff;
      if (options.port === undefined || !validPort(options.port) || (options.host != null && options.host !== '' && (typeof options.host !== 'string' || options.host.includes('\u0000'))) || (options.lookup !== undefined && typeof options.lookup !== 'function')) {
        return ReflectApply(connect, this, args);
      }
      const host = options.host || 'localhost';
      const port = Number(options.port);
      const literal = policy.host(host, port);
      if (literal) {
        const err = refuse(this, { host, address: host, port, reason: literal });
        if (err) {
          process.nextTick(() => this.destroy(err));
          return this;
        }
      }
      if (net.isIP(host)) pass(host, port);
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
          // what is not an address (a lookup that answered nothing usable) is Node's to refuse, as it would
          if (list.some((a) => typeof a?.address !== 'string' || !net.isIP(a.address))) return cb(err, address, fam);
          for (const a of list) {
            const reason = policy.address(a.address, port, named);
            const refused = reason ? refuse(this, { host: hostname, address: a.address, port, reason }) : null;
            if (refused) return cb(refused);
            pass(a.address, port);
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
        return ReflectApply(connect, this, [copy, ...args.slice(1)]);
      }
      return ReflectApply(connect, this, [guarded, ...(rest ?? args.slice(1))]);
    },
    // before the app, left open for a tracing tool that wraps sockets as the app loads; the handle's check holds either way
    writable: takeOver,
    configurable: takeOver,
    enumerable: false,
  });
  guardUdp(policy, refuse, pass, allowed);
  state = wanted;
  // as text now, for either mode: the app may have changed JSON.stringify by the time it starts a worker
  const carriedAs = (m) => JSON.stringify({ allow: allow ?? null, allowMetadata, mode: m, policy: Boolean(policyFile) });
  const [enforced, reported] = [carriedAs('enforce'), carriedAs('report')];
  const carried = () => (mode === 'report' ? reported : enforced);
  carryToWorkers(carried, () => mode, (line) => safely(log, line));
  if (!takeOver) return;
  let adopted = false;
  Object.defineProperty(globalThis, ADOPT, {
    value: (theirs, next) => {
      if (adopted || theirs !== destinations) return false;
      adopted = true;
      ({ mode, log, onRefused } = next);
      state = JSON.stringify({ allow: allow ?? null, allowMetadata, mode });
      const now = Object.getOwnPropertyDescriptor(net.Socket.prototype, 'connect');
      if (now?.configurable && 'value' in now) Object.defineProperty(net.Socket.prototype, 'connect', { value: now.value, writable: false, configurable: false, enumerable: false });
      return true;
    },
    writable: false,
    configurable: false,
    enumerable: false,
  });
}

/** What a handle answers when the guard refuses: EACCES, as this system numbers it. */
const refusedCode = () => [...getSystemErrorMap()].find(([, [name]]) => name === 'EACCES')?.[0] ?? -13;

/**
 * The TCP handle's own connect, where every connection ends with the address it goes to: what comes past the checks above
 * (a host given as an array, which Node reads as its text; a getter; a handle used directly) is checked here. The
 * handle's class is not public: it is taken from a socket that begins to connect and is closed before it does.
 */
function guardHandle(connect, allowed) {
  const socket = new net.Socket();
  socket.on('error', () => {});
  ReflectApply(connect, socket, [{ host: '127.0.0.1', port: 9 }]);
  const proto = socket._handle && Object.getPrototypeOf(socket._handle);
  socket.destroy();
  const refused = refusedCode();
  for (const name of ['connect', 'connect6']) {
    const original = proto?.[name];
    if (typeof original !== 'function') throw new Error('[lootless] egress: this Node version has no TCP handle to guard');
    Object.defineProperty(proto, name, {
      value: function (req, address, port, ...rest) {
        const to = String(address);
        const at = Number(port);
        const owner = Object.getOwnPropertySymbols(this).find((s) => s.description === 'owner_symbol');
        const host = owner && this[owner]?._host;
        return allowed(to, at, typeof host === 'string' ? host : null) ? ReflectApply(original, this, [req, to, at, ...rest]) : refused;
      },
      writable: false,
      configurable: false,
      enumerable: true,
    });
  }
}

// Worker threads: a worker created from now on starts with this guard, these options, before its first line. Under
// lootless-start's worker guard (src/worker-guard.js), which keeps workers on the process's flags and preload, the
// options go in the worker's environment (LOOTLESS_EGRESS) and the preload installs them. Otherwise the worker's env
// gets them too, with this guard's worker entry as a --require in its NODE_OPTIONS: Node reads a worker's NODE_OPTIONS
// from an env object and keeps the inherited execArgv as it is, and runs --require (not --import) for eval workers as
// well. execArgv is left alone: a worker given execArgv no longer inherits, and Node refuses process-wide flags there.
// A worker with SHARE_ENV cannot be given the entry (Node does not read its NODE_OPTIONS): refused, as lockdown does.
// Node's worker tests run against this (test/node-conformance).
const WORKER_ENTRY = fileURLToPath(new URL('./egress-worker.cjs', import.meta.url));
// NODE_OPTIONS quoting: inside double quotes, a backslash escapes the next character
const WORKER_REQUIRE = `--require "${WORKER_ENTRY.replace(/[\\"]/g, '\\$&')}"`;
/** NODE_OPTIONS without the guard's entry (the worker entry removes itself; a worker's own workers add it again). */
export function withoutEntry(nodeOptions) {
  return String(nodeOptions).split(WORKER_REQUIRE).join('').trim();
}
function carryToWorkers(carried, modeNow, log) {
  const workerThreads = process.getBuiltinModule('node:worker_threads');
  // a worker's options (a plain copy, read once), with the entry and the options added to its env
  const withEntry = (opts) => {
    if (opts.env === workerThreads.SHARE_ENV) {
      const what = 'a worker sharing the environment (SHARE_ENV) cannot be given the egress guard';
      const fix = 'leave env out, or pass an object (env: { ...process.env })';
      if (modeNow() === 'enforce') throw Object.assign(new Error(withHint(`[lootless] egress: ${what}`, fix, SEE.egress)), { code: 'ERR_LOOTLESS_EGRESS' });
      log(withHint(`[lootless] egress (report mode): ${what}; in enforce mode it is refused`, fix, SEE.egress));
      return opts;
    }
    const source = opts.env === undefined || opts.env === null ? process.env : opts.env;
    if (typeof source !== 'object') return opts; // Node refuses it, with its own error
    const env = {};
    for (const [k, v] of Object.entries(source)) env[k] = v;
    const prior = env.NODE_OPTIONS === undefined ? '' : withoutEntry(env.NODE_OPTIONS);
    env.NODE_OPTIONS = prior ? `${prior} ${WORKER_REQUIRE}` : WORKER_REQUIRE;
    env.LOOTLESS_EGRESS = carried();
    opts.env = env;
    return opts;
  };
  carryEgress(carried, withEntry);
  if (workersGuarded()) return;
  // not fixed: lockdown's worker guard (at listen(), right after this) wraps it and fixes it in place
  replaceWorker((filename, options) => {
    const opts = {};
    // a function's properties count as an object's (Node reads them), and nothing of any other value
    if (options !== null && (typeof options === 'object' || typeof options === 'function')) for (const k of Reflect.ownKeys(options)) opts[k] = options[k];
    return [filename, withEntry(opts)];
  }, { fixed: false });
  nodeModule.syncBuiltinESMExports();
}
// whether Worker can be wrapped (or is a worker guard's already): checked before anything is installed
function workersCarriable() {
  if (workersGuarded()) return true;
  const d = Object.getOwnPropertyDescriptor(process.getBuiltinModule('node:worker_threads'), 'Worker');
  return !d || d.configurable;
}

/**
 * In a worker thread: the guard with the options its creator's guard carried (resolved already: the policy is not read
 * again). Called by the worker entry and by lootless-start's preload; does nothing on the main thread.
 */
export function guardWorkerEgress(carried, fallback = null) {
  if (isMainThread) return false;
  let options = null;
  if (carried) {
    try {
      options = JSON.parse(carried);
    } catch {}
  }
  options ??= fallback;
  if (!options) return false;
  const { allow, allowMetadata, mode, policy } = options;
  if (allow !== null && allow !== undefined && !Array.isArray(allow)) throw new TypeError('[lootless] egress (worker): allow must be an array');
  if (typeof allowMetadata !== 'boolean' || (mode !== 'enforce' && mode !== 'report')) throw new TypeError('[lootless] egress (worker): bad options');
  install({ allow: allow ?? undefined, allowMetadata, mode, log: (line) => process.stderr.write(`${line}\n`), onRefused: () => {}, policyFile: policy === true });
  if (carriedHere() === undefined) Object.defineProperty(globalThis, HERE, { value: state, writable: false, configurable: false, enumerable: false });
  return true;
}

/**
 * UDP (dgram): a datagram goes where send() or connect() says, checked as a TCP connection is. A name is resolved here
 * (with the socket's family) and the datagram sent to the address that was checked, so that what is checked is what is
 * reached. A connected socket's send() was checked at connect(). Below them the handle's own send and connect, where
 * every datagram's address ends up, check it again: a method a later Node adds (connectSync, in 24 and 26) and a handle
 * used directly come past the ones wrapped here.
 */
function guardUdp(policy, refuse, pass, allowed) {
  const proto = dgram.Socket.prototype;
  guardUdpHandle(allowed);
  const originalSend = proto.send;
  const originalConnect = proto.connect;
  // a socket's own lookup (createSocket({ lookup })), used to resolve its names as Node would
  const lookups = new WeakMap();
  const originalCreate = dgram.createSocket;
  Object.defineProperty(dgram, 'createSocket', {
    value: function createSocket(type, listener) {
      const socket = ReflectApply(originalCreate, dgram, [type, listener]);
      if (type && typeof type === 'object' && typeof type.lookup === 'function') lookups.set(socket, type.lookup);
      return socket;
    },
    writable: false,
    configurable: false,
    enumerable: true,
  });
  process.getBuiltinModule('node:module').syncBuiltinESMExports(); // import { createSocket } from 'node:dgram' too
  const connected = (socket) => {
    try {
      socket.remoteAddress();
      return true;
    } catch {
      return false;
    }
  };
  // What Node would throw at once it still throws at once: a call Node refuses is passed to it as it is, before any
  // lookup. The checks below are those of Node's lib/dgram.js (send, sliceBuffer, fixBufferList, connect,
  // validatePort, healthCheck), in its order; Node's own dgram tests run against this guard (test/node-conformance).
  const validPort = (p) => (typeof p === 'number' || (typeof p === 'string' && p.trim().length > 0)) && +p === +p >>> 0 && +p <= 0xffff && +p !== 0;
  const isView = (b) => ArrayBuffer.isView(b);
  const message = (buffer, offset, length, long) => {
    if (long) {
      if (typeof buffer !== 'string' && !isView(buffer)) return false;
      const size = typeof buffer === 'string' ? Buffer.byteLength(buffer) : buffer.byteLength;
      const o = offset >>> 0;
      const l = length >>> 0;
      return o <= size && o + l <= size;
    }
    if (Array.isArray(buffer)) return buffer.every((b) => typeof b === 'string' || isView(b));
    return typeof buffer === 'string' || isView(buffer);
  };
  // closed sockets (Node's healthCheck), and connects under way (a second one throws, as Node's state says)
  const closed = new WeakSet();
  const connecting = new WeakSet();
  const originalClose = proto.close;
  Object.defineProperty(proto, 'close', {
    value: function close(...args) {
      closed.add(this);
      return ReflectApply(originalClose, this, args);
    },
    writable: false,
    configurable: false,
    enumerable: false,
  });
  const deliver = (socket, callback, err) =>
    process.nextTick(() => {
      if (typeof callback === 'function') callback(err);
      else socket.emit('error', err);
    });
  // checks the address, then calls go(address as checked); a refusal goes to onError
  const check = (socket, port, address, onError, go) => {
    const loopback = socket.type === 'udp6' ? '::1' : '127.0.0.1';
    const host = address === undefined || address === null || address === '' ? loopback : String(address);
    const p = Number(port);
    if (net.isIP(host)) {
      const reason = policy.address(host, p, false);
      const err = reason ? refuse(socket, { host, address: host, port: p, reason }) : null;
      if (err) return onError(err);
      pass(host, p);
      return go(address);
    }
    const named = policy.named(host, p);
    const lookup = lookups.get(socket) ?? dns.lookup;
    lookup(host, socket.type === 'udp6' ? 6 : 4, (lookupErr, ip) => {
      if (lookupErr) return onError(lookupErr);
      const reason = policy.address(String(ip), p, named);
      const err = reason ? refuse(socket, { host, address: ip, port: p, reason }) : null;
      if (err) return onError(err);
      pass(String(ip), p);
      // the socket may have been closed or connected meanwhile: closed, the datagram is dropped, as Node drops one whose
      // lookup ends after close(); anything else Node throws goes to the caller's callback
      try {
        go(ip);
      } catch (e) {
        if (e?.code !== 'ERR_SOCKET_DGRAM_NOT_RUNNING') onError(e);
      }
    });
  };
  Object.defineProperty(proto, 'send', {
    value: function send(...args) {
      // a connected socket's send (any form) goes where connect() went, which was checked
      if (connected(this)) return ReflectApply(originalSend, this, args);
      // the two forms Node accepts, told apart as Node does: (msg, offset, length, port, address, cb) or (msg, port, address, cb)
      const [, , , port, address] = args;
      const long = Boolean(address || (port && typeof port !== 'function'));
      const portAt = long ? 3 : 1;
      let addressAt = long ? 4 : 2;
      if (typeof args[addressAt] === 'function') addressAt = -1; // (msg, port, cb): no address, the loopback
      const addr = addressAt === -1 ? undefined : args[addressAt];
      if (!message(args[0], args[1], args[2], long) || !validPort(args[portAt]) || (addr !== undefined && addr !== null && typeof addr !== 'string') || closed.has(this)) return ReflectApply(originalSend, this, args);
      const cb = args.find((a, i) => i > portAt && typeof a === 'function');
      return check(this, args[portAt], addr, (err) => deliver(this, cb, err), (checked) => {
        if (addressAt !== -1 && checked !== undefined) args[addressAt] = checked;
        ReflectApply(originalSend, this, args);
      });
    },
    writable: false,
    configurable: false,
    enumerable: false,
  });
  Object.defineProperty(proto, 'connect', {
    value: function connect(port, address, callback) {
      const cb = typeof address === 'function' ? address : callback;
      const addr = typeof address === 'function' ? undefined : address;
      if (!validPort(port) || connected(this) || (addr !== undefined && addr !== null && typeof addr !== 'string') || closed.has(this)) return ReflectApply(originalConnect, this, [port, address, callback].filter((a) => a !== undefined));
      // Node marks the socket as connecting at once: a second connect while a name is looked up throws, as it would
      if (connecting.has(this)) throw Object.assign(new Error('Already connected'), { code: 'ERR_SOCKET_DGRAM_IS_CONNECTED' });
      connecting.add(this);
      const done = () => connecting.delete(this);
      // a refused connect is an 'error' of the socket, as a failed one is: the callback is a 'connect' listener
      return check(
        this,
        port,
        addr,
        (err) => {
          done();
          process.nextTick(() => this.emit('error', err));
        },
        (checked) => {
          done();
          ReflectApply(originalConnect, this, [port, checked ?? addr, cb].filter((a) => a !== undefined));
        },
      );
    },
    writable: false,
    configurable: false,
    enumerable: false,
  });
}

/** The UDP handle's connect and send. Its class is taken from a socket that is closed unused. */
function guardUdpHandle(allowed) {
  const socket = dgram.createSocket('udp4');
  let proto = null;
  for (const key of Object.getOwnPropertySymbols(socket)) {
    const handle = socket[key]?.handle;
    if (typeof handle?.send6 === 'function') proto = Object.getPrototypeOf(handle);
  }
  socket.close();
  const refused = refusedCode();
  // writable: Node itself assigns a udp6 handle its own connect and send. The unguarded functions are gone either way.
  const fix = (name, value) => Object.defineProperty(proto, name, { value, writable: true, configurable: false, enumerable: true });
  for (const name of ['connect', 'connect6', 'send', 'send6']) {
    const original = proto?.[name];
    if (typeof original !== 'function') throw new Error('[lootless] egress: this Node version has no UDP handle to guard');
    if (name.startsWith('connect')) {
      fix(name, function (address, port) {
        const to = String(address);
        const at = Number(port);
        return allowed(to, at, null) ? ReflectApply(original, this, [to, at]) : refused;
      });
    } else {
      // (req, list, count, port, address, callback), or (req, list, count, callback) on a connected socket
      fix(name, function (...args) {
        if (args.length > 4) {
          args[3] = Number(args[3]);
          args[4] = String(args[4]);
          if (!allowed(args[4], args[3], null)) return refused;
        }
        return ReflectApply(original, this, args);
      });
    }
  }
}

/** The options of the guard in this thread, or null. */
export function egressStatus() {
  const installed = state ?? carriedHere();
  return installed ? JSON.parse(installed) : null;
}
