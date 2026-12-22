// The request gate under lootless-start: src/request-gate.js in front of any framework (Express, Fastify, Next.js, Koa,
// a bare http server), without a change to the app.
//
// Node hands every request it has parsed to its server with server.emit(), and http, https, and http2 servers all
// inherit from net.Server: an emit on net.Server.prototype sees each request before the app's listeners do (read in
// lib/_http_server.js and lib/internal/http2/{core,compat}.js of Node 22.19, 22.24, and 24.24). HTTP/2 is checked at
// the 'stream' event of its session, from which the server's events are made.
//
// Modes: 'report' (the default) changes nothing and says on stderr what 'enforce' would refuse or take out; 'enforce'
// answers 400 before the app sees the request, takes internal headers out, and keeps Node's parser strict; 'off'.
// This is for requests, not against code in the app, which can listen in other ways.
import {
  ArrayPrototypeIncludes,
  FsWriteSync,
  JSONStringify,
  ObjectDefineProperty,
  ObjectGetPrototypeOf,
  ReflectApply,
  ReflectDeleteProperty,
  ReflectGetOwnPropertyDescriptor,
  RegExpPrototypeExec,
  SafeMap,
  MapPrototypeGet,
  MapPrototypeSet,
  SafeWeakMap,
  WeakMapPrototypeGet,
  WeakMapPrototypeHas,
  WeakMapPrototypeSet,
  StringPrototypeCharCodeAt,
  StringPrototypeIndexOf,
  StringPrototypeSlice,
  StringPrototypeStartsWith,
  SymbolFor,
  ArrayPrototypeJoin,
} from './primordials-core.js';
import { Refusal, TARGET_RULES, checkFraming, dashed, dropInternalHeaders, dropRaw, internalHeaders, parseTarget } from './request-gate.js';
import { withHint, SEE } from './hints.js';

export const GATE_MODES = ['report', 'enforce', 'off'];
/** What an exception may name. Framing has none: where a body ends is not a matter of the app's. */
export const GATE_RULES = [...TARGET_RULES.filter((r) => r !== 'semicolon'), 'lenient-parser'];
const GATED = SymbolFor('lootless.gated');
/**
 * A server whose own handler asks src/request-gate.js (app.listen, Shield) checks and logs its requests itself: they are
 * left to it, as long as nobody else listens for them (socket.io puts a listener of its own in front).
 */
export const markGated = (server) => ObjectDefineProperty(server, GATED, { value: server.rawListeners('request') });
const leftTo = (server) => {
  const own = server[GATED];
  if (own === undefined) return false;
  const now = server.rawListeners('request');
  if (now.length !== own.length) return false;
  for (let i = 0; i < own.length; i++) if (now[i] !== own[i]) return false;
  return true;
};
const INSTALLED = SymbolFor('lootless.gate');

/** Next.js's code in the browser sends these itself; Next.js does not take them for its internal ones. */
const fromBrowser = (name) => StringPrototypeStartsWith(name, 'x-nextjs-') || name === 'x-middleware-prefetch';
const EVERY_MS = 10_000;
const BODY = 'Bad Request\n';

/** The path of a request for a log line: no query (it may hold secrets), printable ASCII, not long. */
function shown(url) {
  if (typeof url !== 'string') return '';
  const q = StringPrototypeIndexOf(url, '?');
  const text = StringPrototypeSlice(q === -1 ? url : StringPrototypeSlice(url, 0, q), 0, 200);
  let out = '';
  for (let i = 0; i < text.length; i++) {
    const c = StringPrototypeCharCodeAt(text, i);
    out += c > 32 && c < 127 ? text[i] : '?';
  }
  return out;
}

/**
 * Install the gate in this thread; once. except: rule names; headers: internal headers the app takes from clients (in
 * lower case); log(line), for tests.
 */
export function installGate({ mode = 'report', except = [], headers: taken = [], policy = false, log = (line) => FsWriteSync(2, `${line}\n`) } = {}) {
  if (mode === 'off') return false;
  if (mode !== 'report' && mode !== 'enforce') throw new Error(`[lootless] request gate: unknown mode ${JSONStringify(mode)}`);
  const { prototype } = process.getBuiltinModule('node:net').Server;
  if (ReflectGetOwnPropertyDescriptor(prototype, INSTALLED)) return false;
  const enforce = mode === 'enforce';
  const target = { maxUrl: Infinity, allowSemicolon: true, except }; // Node limits the head of a request (16 KB)
  const keep = (name) => {
    const plain = dashed(name);
    return fromBrowser(plain) || ArrayPrototypeIncludes(taken, plain);
  };

  // one line for a rule at once, then one in EVERY_MS with how many there were: a client must not fill the log
  const said = new SafeMap();
  const say = (rule, what, instead, fix) => {
    const now = performance.now();
    const last = MapPrototypeGet(said, rule);
    if (last !== undefined && now - last.at < EVERY_MS) {
      last.more++;
      return;
    }
    const more = last?.more ? ` (and ${last.more} more like it before)` : '';
    MapPrototypeSet(said, rule, { at: now, more: 0 });
    try {
      log(last === undefined ? withHint(`[lootless] request gate: ${what}; ${instead}`, fix, SEE.gate) : `[lootless] request gate: ${what}; ${instead}${more}`);
    } catch {
      /* stderr is gone */
    }
  };
  const turnOn = policy ? '"gate": { "mode": "enforce" } in lootless.policy.json' : 'lootless-start --gate enforce';
  const allowing = (entry) => `a request the app must take: "gate": { "except": [{ ${entry}, "reason": "..." }] } in lootless.policy.json`;
  const sayRefused = (method, url, r) => say(r.rule, `${shown(method)} ${shown(url)}: ${r.detail ?? 'not a path'} (${r.rule})`, enforce ? 'refused' : `it would be refused by ${turnOn}`, r.rule === 'framing' ? undefined : allowing(`"rule": "${r.rule}"`));
  const sayHeaders = (names, method, url) => say('header', `${shown(method)} ${shown(url)} came with ${shown(ArrayPrototypeJoin(names, ','))}, which only a framework or a proxy sets`, enforce ? 'taken out' : `it would be taken out by ${turnOn}`, allowing(`"header": "${StringPrototypeSlice(dashed(names[0]), 0, 60)}"`));

  /** A Refusal, or null. raw, max: as checkFraming takes them. */
  const check = (method, url, headers, raw, max) => {
    const framing = checkFraming(headers, raw, max);
    if (framing !== null) return framing;
    if (method === 'CONNECT' || (method === 'OPTIONS' && url === '*')) return null; // these name no path
    const r = parseTarget(url, target);
    if (r instanceof Refusal) return r;
    // letters and digits need no encoding: /%61dmin is /admin to most frameworks, and not to a proxy's rule that
    // compares text. Said, not refused: how often clients that mean no harm send this is not known
    const q = StringPrototypeIndexOf(url, '?');
    if (RegExpPrototypeExec(/%(?:3\d|[46][1-9a-f]|[57][\da])/i, q === -1 ? url : StringPrototypeSlice(url, 0, q)) !== null) say('encoded-letter', `${shown(method)} ${shown(url)}: an encoded letter or digit in the path`, 'not refused: a rule in front of the app that compares the text of a path does not see it');
    return null;
  };

  const seen = new SafeWeakMap(); // request, or HTTP/2 stream → whether it was refused
  /**
   * Whether to refuse the request that key stands for; checked once, however often it is emitted. headers(): Node makes
   * them when they are first read, which can fail. drop(headers): takes internal headers out, and returns their names.
   */
  const refuses = (key, method, url, headers, drop, raw, max) => {
    if (WeakMapPrototypeHas(seen, key)) return WeakMapPrototypeGet(seen, key);
    let refused = false;
    try {
      const h = headers();
      const r = check(method, url, h, raw, max);
      if (r !== null) {
        sayRefused(method, url, r);
        refused = enforce;
      }
      if (!refused) {
        const names = enforce ? drop(h) : internalHeaders(h, keep);
        if (names.length) sayHeaders(names, method, url);
      }
    } catch (e) {
      refused = enforce; // what cannot be checked is not passed on
      say('error', `a request could not be checked (${shown(e?.message)})`, enforce ? 'refused' : 'passed on');
    }
    WeakMapPrototypeSet(seen, key, refused);
    return refused;
  };
  // sockets with a refused request: what came behind it on the connection may be the rest of that request
  const closing = new SafeWeakMap();
  /** For an event of server with a request: 'pass', 'refuse', or 'ignore' (it came behind a refused one). */
  const judge = (server, req) => {
    const { stream } = req; // HTTP/2, checked as a stream already
    if (stream !== undefined && stream !== null && WeakMapPrototypeHas(seen, stream)) return WeakMapPrototypeGet(seen, stream) ? 'ignore' : 'pass';
    const { socket } = req;
    const known = socket !== null && typeof socket === 'object';
    if (known && WeakMapPrototypeHas(closing, socket)) return 'ignore';
    const max = typeof server.maxHeadersCount === 'number' ? server.maxHeadersCount : undefined;
    if (!refuses(req, req.method, req.url, () => req.headers, () => dropInternalHeaders(req, keep), req.rawHeaders ?? null, max)) return 'pass';
    if (known) WeakMapPrototypeSet(closing, socket, true);
    return 'refuse';
  };
  const refusesStream = (stream, headers, raw) => {
    if (headers === null || typeof headers !== 'object' || typeof headers[':method'] !== 'string') return false;
    const drop = () => {
      const names = internalHeaders(headers, keep);
      for (let i = 0; i < names.length; i++) ReflectDeleteProperty(headers, names[i]);
      if (names.length && raw) dropRaw(raw, names);
      return names;
    };
    // an extended CONNECT (a WebSocket) names a path
    const method = headers[':method'] === 'CONNECT' && headers[':path'] !== undefined ? 'CONNECT (extended)' : headers[':method'];
    return refuses(stream, method, headers[':path'], () => headers, drop, null);
  };

  const answer = (res) => {
    try {
      res.writeHead(400, { 'content-type': 'text/plain; charset=utf-8', 'content-length': BODY.length, 'cache-control': 'no-store', connection: 'close' });
      res.end(BODY);
    } catch {
      res.destroy?.();
    }
  };
  const answerSocket = (socket) => {
    // Node has taken its own listeners off this socket: without one, a client that resets it would end the process
    socket.on('error', () => {});
    socket.resume();
    socket.end(`HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: ${BODY.length}\r\n\r\n${BODY}`);
    setTimeout(() => socket.destroy(), 2000).unref();
  };
  // the body is left unread: Node then closes the stream after the answer, whether or not the client ends it
  const answerStream = (stream) => {
    stream.on('error', () => {});
    try {
      stream.respond({ ':status': 400, 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' });
      stream.end(BODY);
    } catch {
      stream.destroy();
    }
  };

  const base = ObjectGetPrototypeOf(prototype);
  const isRequest = (a) => a !== null && typeof a === 'object' && typeof a.url === 'string' && typeof a.method === 'string';
  // a session has its own 'stream' event, which an app can listen to instead of the server's
  const guardSession = (session) => {
    const own = session.emit;
    ObjectDefineProperty(session, 'emit', {
      value: function emit(event, stream, headers, flags, raw) {
        if (event === 'stream' && refusesStream(stream, headers, raw)) {
          answerStream(stream);
          return true;
        }
        return ReflectApply(own, this, arguments);
      },
      writable: true,
      enumerable: false,
      configurable: true,
    });
  };
  const emit = function emit(event, a, b) {
    if (event === 'request' || event === 'checkContinue' || event === 'checkExpectation' || event === 'upgrade' || event === 'connect') {
      if (isRequest(a) && !(event === 'request' && leftTo(this))) {
        const verdict = judge(this, a);
        if (verdict === 'refuse') {
          if (typeof b?.writeHead === 'function') answer(b); // a response; an upgrade over HTTP/1.1 has only a socket
          else answerSocket(b);
        }
        if (verdict !== 'pass') return true;
      }
    } else if (event === 'session' && typeof a?.altsvc === 'function') guardSession(a);
    // looked up now: the domain module, and tracing tools, replace it
    return ReflectApply(base.emit, this, arguments);
  };
  ObjectDefineProperty(prototype, 'emit', { value: emit, writable: true, enumerable: false, configurable: true });
  ObjectDefineProperty(prototype, INSTALLED, { value: true, writable: false, enumerable: false, configurable: false });

  // A lenient parser takes what the strict one refuses (both ways to say where a body ends, for one). Node keeps the
  // option on the server and reads it at each connection. httpValidation 'relaxed' (Node 24) is about characters in
  // values only: left alone
  if (!ArrayPrototypeIncludes(except, 'lenient-parser')) {
    const sayLenient = (what) => say('lenient-parser', `${what} makes Node's HTTP parser take malformed requests (lenient-parser)`, enforce ? 'ignored: the parser stays strict' : `it would be ignored by ${turnOn}`, allowing('"rule": "lenient-parser"'));
    const strict = (name, lenient, instead) => {
      const given = new SafeWeakMap();
      ObjectDefineProperty(prototype, name, {
        get() {
          const v = WeakMapPrototypeGet(given, this);
          return enforce && (v === lenient || (v === undefined && instead === false)) ? instead : v;
        },
        set(v) {
          if (v === lenient) sayLenient(`a server with ${name}: ${JSONStringify(v)}`);
          WeakMapPrototypeSet(given, this, v);
        },
        enumerable: false,
        configurable: true,
      });
    };
    strict('insecureHTTPParser', true, false); // false also where the option is not given: --insecure-http-parser
    strict('httpValidation', 'insecure', 'strict');
    const flag = /(?:^|[\s"])--insecure[-_]http[-_]parser(?:$|[\s"])/;
    if (RegExpPrototypeExec(flag, ArrayPrototypeJoin(process.execArgv, ' ')) || RegExpPrototypeExec(flag, `${process.env.NODE_OPTIONS ?? ''}`)) sayLenient('--insecure-http-parser');
  }
  return true;
}
