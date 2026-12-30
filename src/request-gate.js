// Checks of a request that hold for any server: what has two readings is refused, and headers that only a proxy or a
// framework sets are not taken from a client. Shield (in front of an app), the Lootless server (inside one), and
// lootless-start (src/start-gate.js, for any framework) ask here, so that none accepts what another refuses.
//
// These read what Node has parsed. They do not parse the raw bytes again: a second parser that reads a request
// differently is what request smuggling needs.
//
// Built-ins as they were at load (src/primordials-core.js): under lootless-start this runs in the app's process.
import {
  ArrayPrototypeIncludes,
  ObjectKeys,
  ReflectDeleteProperty,
  RegExpPrototypeExec,
  StringPrototypeCharCodeAt,
  StringPrototypeIncludes,
  StringPrototypeIndexOf,
  StringPrototypeSlice,
  StringPrototypeSplit,
  StringPrototypeStartsWith,
  StringPrototypeToLowerCase,
} from './primordials-core.js';

const decode = decodeURIComponent;
const { fromCharCode } = String;
const { parseInt } = Number;

/** A segment that is not UTF-8, decoded byte by byte. */
function decodeBytes(seg) {
  let out = '';
  for (let i = 0; i < seg.length; i++) {
    if (seg[i] === '%' && matches(/^[0-9a-f]{2}$/i, StringPrototypeSlice(seg, i + 1, i + 3))) {
      out += fromCharCode(parseInt(StringPrototypeSlice(seg, i + 1, i + 3), 16));
      i += 2;
    } else out += seg[i];
  }
  return out;
}
const matches = (re, text) => RegExpPrototypeExec(re, text) !== null;

/** Why a request is refused: the status and message for the client, the event and its detail for the log, and the rule. */
export class Refusal {
  constructor(status, message, event, detail, rule) {
    this.status = status;
    this.message = message;
    this.event = event;
    this.detail = detail;
    this.rule = rule;
  }
}

/** Node keeps this many headers of a request in `headers` (server.maxHeadersCount changes it). */
const MAX_HEADERS = 1000;

/** A host as it is compared: in lower case, and without the port that its scheme stands for. */
function hostName(host, scheme) {
  const name = StringPrototypeToLowerCase(host);
  const port = scheme === 'https' ? ':443' : scheme === 'http' ? ':80' : null;
  return port !== null && name.length > port.length && StringPrototypeSlice(name, -port.length) === port ? StringPrototypeSlice(name, 0, -port.length) : name;
}

/**
 * Where the body ends, and which host is asked, must have one reading, whatever parser is in front of this server or
 * behind it. Null when they have.
 * raw: rawHeaders. Node 22.19 leaves headers past its limit out of `headers`, and other versions out of both, while its
 * parser goes by them: at the limit, what was sent is not known. (Later versions answer 431 past it.)
 */
export function checkFraming(headers, raw = null, max = MAX_HEADERS) {
  const te = headers['transfer-encoding'];
  const cl = headers['content-length'];
  const refused = (detail) => new Refusal(400, 'Bad request', 'smuggling_rejected', detail, 'framing');
  if (raw !== null && max > 0 && raw.length >= max * 2) return refused('as many headers as are read, or more');
  if (raw !== null) {
    // Node keeps the first and drops the others; a proxy may go by another
    let hosts = 0;
    for (let i = 0; i < raw.length; i += 2) if (raw[i]?.length === 4 && StringPrototypeToLowerCase(raw[i]) === 'host') hosts++;
    if (hosts > 1) return refused('more than one host');
  }
  // HTTP/2 has a name for it of its own, and may bring the old one along: apps and proxies differ in which they go by
  const authority = headers[':authority'];
  const { host } = headers;
  if (authority !== undefined && host !== undefined && (typeof host !== 'string' || hostName(authority, headers[':scheme']) !== hostName(host, headers[':scheme']))) return refused('an :authority and a host that differ');
  if (te !== undefined && cl !== undefined) return refused('content-length with transfer-encoding');
  if (te !== undefined && StringPrototypeToLowerCase(te) !== 'chunked') return refused('transfer-encoding');
  if (cl !== undefined && !matches(/^\d{1,15}$/, cl)) return refused('content-length');
  return null;
}

/** The rules of parseTarget that `except` may name. */
export const TARGET_RULES = ['target', 'fragment', 'encoded-separator', 'semicolon', 'encoding', 'dot-segment', 'empty-segment', 'control-character'];
const DOTS = 'dot or empty segment';

/**
 * The request target as { segments, search }: the path's segments decoded, and the query as it was sent. A Refusal when
 * the path can be read in more than one way: it is not normalized, so no two readers can disagree about what was asked for.
 * except: names of rules (TARGET_RULES) that do not refuse; the others still hold for what those let through.
 */
export function parseTarget(rawUrl, { maxUrl = 8192, allowSemicolon = false, except = [] } = {}) {
  const on = (rule) => !ArrayPrototypeIncludes(except, rule);
  const badPath = (rule, detail) => new Refusal(400, 'Bad path', 'bad_path', detail, rule);
  if (typeof rawUrl !== 'string' || rawUrl.length > maxUrl || (!StringPrototypeStartsWith(rawUrl, '/') && on('target'))) return new Refusal(400, 'Bad request target', 'bad_path', undefined, 'target');
  // a request target has no fragment: an app that cuts it off (Express) would route /admin#x to /admin
  if (StringPrototypeIncludes(rawUrl, '#') && on('fragment')) return badPath('fragment', 'fragment');
  const q = StringPrototypeIndexOf(rawUrl, '?');
  let rawPath = q === -1 ? rawUrl : StringPrototypeSlice(rawUrl, 0, q);
  if (!StringPrototypeStartsWith(rawPath, '/')) {
    // let through by `except`: http://host/path, whose path is checked
    const origin = RegExpPrototypeExec(/^[a-z][a-z0-9+.-]*:\/\/[^/\\#]*/i, rawPath);
    if (origin !== null) rawPath = StringPrototypeSlice(rawPath, origin[0].length);
    if (!StringPrototypeStartsWith(rawPath, '/')) rawPath = `/${rawPath}`;
  }
  const separators = matches(/%2f|%5c|\\/i, rawPath);
  if ((separators || matches(/%00/, rawPath)) && on('encoded-separator')) return badPath('encoded-separator', 'encoded separator');
  if (!allowSemicolon && StringPrototypeIncludes(rawPath, ';') && on('semicolon')) return badPath('semicolon', 'semicolon');
  const segments = rawPath === '/' ? [] : StringPrototypeSplit(StringPrototypeSlice(rawPath, 1), '/');
  if (segments.length && segments[segments.length - 1] === '') segments.length--; // a trailing slash
  for (let i = 0; i < segments.length; i++) {
    let seg;
    try {
      seg = decode(segments[i]);
    } catch {
      if (on('encoding')) return badPath('encoding', 'encoding');
      seg = decodeBytes(segments[i]); // the other rules hold for it
    }
    if (seg === '' && on('empty-segment')) return badPath('empty-segment', DOTS);
    if (matches(/[\x00-\x1f\x7f]/, seg) && on('control-character')) return badPath('control-character', DOTS);
    // ".", "..", and "..;x", which is ".." to servers that cut path parameters off (Tomcat); between the separators
    // that were let through, too
    if (matches(separators ? /(?:^|[/\\])\.\.?(?:[;/\\]|$)/ : /^\.\.?(?:;|$)/, seg) && on('dot-segment')) return badPath('dot-segment', DOTS);
    segments[i] = seg;
  }
  return { segments, search: q === -1 ? '' : StringPrototypeSlice(rawUrl, q + 1) };
}

/** Headers by which a framework or a proxy tells an app what to run: never from a client, and a sign of an attack. */
const INTERNAL = /^(x-middleware-.*|x-nextjs-.*|x-invoke-.*|x-matched-path|x-now-.*|x-original-url|x-rewrite-url|x-http-method(-override)?|x-method-override)$/;
/** Headers that say where a request came from: only a proxy knows. */
const FORWARDING = new RegExp(`^(${[
  'x-forwarded(-.*)?', 'forwarded(-for(-ip)?)?', 'x-original-forwarded-for', 'x-real-ip', 'x-client-ip', 'client-ip', 'x-client-address',
  'x-remote-(ip|addr|host)', 'x-originating-ip', 'x-original-host', 'x-host', '(x-)?true-client-ip', 'x-cluster-client-ip', '(wl-)?proxy-client-ip',
  // as a CDN or cloud load balancer names it: an app that reads one trusts that only that service sets it
  'cf-connecting-ip(v6)?', 'cf-pseudo-ipv4', 'fastly-client-ip', 'fly-client-ip', 'x-envoy-external-address', 'x-azure-(clientip|socketip)', 'x-appengine-user-ip', 'x-nf-client-connection-ip', 'x-vercel-.*', 'cloudfront-viewer-address',
].join('|')})$`);
/**
 * What a login proxy says about the user, and what a proxy in front says about the request: an app behind such a proxy
 * reads them, so they pass when Shield is told that one is there. Not the signed ones (Cf-Access-Jwt-Assertion,
 * X-Goog-Iap-Jwt-Assertion, X-Amzn-Oidc-Data), which an app checks by their signature, whoever sent them.
 */
const PROXY_USER = new RegExp(`^(${[
  '(x-)?(remote|webauth|auth-request)-(user|name|email|groups?|roles?|preferred-username|access-token)',
  'x-forwarded-(user|email|groups?|preferred-username|access-token)', 'x-authenticated-(user|userid|email|groups?)',
  'x-goog-authenticated-user-(email|id)', 'cf-access-authenticated-user-email', 'x-ms-client-principal(-.*)?', 'x-ms-token-.*', 'x-amzn-oidc-(identity|accesstoken)',
  'tailscale-.*', 'x-authentik-.*', 'x-vouch-(user|idp-.*)', 'x-consumer-(id|custom-id|username|groups)', 'x-credential-identifier', 'x-pomerium-claim-.*',
  '(x-)?ssl-client-.*', 'x-(ssl|client)-cert(-.*)?', 'x-arr-clientcert', 'x-amzn-mtls-.*', 'x-forwarded-client-cert(-.*)?', 'x-original-(uri|method)', 'x-(url-)?scheme', 'x-script-name',
].join('|')})$`);
/**
 * What no client and no proxy has a reason to send an app: Proxy, which CGI-style apps get as HTTP_PROXY and take for
 * their own setting (httpoxy), and what steers a web server's file sending (Rack::Sendfile, nginx).
 */
const STEERING = /^(proxy|x-sendfile-type|x-accel-.*)$/;

/** Letters, digits, and dashes: PHP, WSGI, and Rack read X_Real_IP and X-Real-IP, and some x.real.ip, as one name. */
export const isPlainName = (name) => matches(/^[a-z0-9-]+$/, name);

/** A header's name (in lower case) as those read it: every other character than a letter or a digit is a dash. */
export function dashed(name) {
  if (isPlainName(name)) return name;
  let out = '';
  for (let i = 0; i < name.length; i++) {
    const c = StringPrototypeCharCodeAt(name, i);
    out += (c >= 97 && c <= 122) || (c >= 48 && c <= 57) ? name[i] : '-';
  }
  return out;
}

/** What a header (its name in lower case) is, in any spelling that is read as its name: 'internal', 'steering', 'user', 'forwarding', or null. */
export function headerKind(name) {
  const plain = dashed(name);
  if (matches(INTERNAL, plain)) return 'internal';
  if (matches(STEERING, plain)) return 'steering';
  if (matches(PROXY_USER, plain)) return 'user'; // before the forwarding ones, which X-Forwarded-User looks like
  if (matches(FORWARDING, plain)) return 'forwarding';
  return null;
}

/** headerKind(name) === 'internal', for every header of every request: all of those names begin with an x. */
const isInternal = (name) => StringPrototypeCharCodeAt(name, 0) === 120 && matches(INTERNAL, dashed(name));

/** The names in `headers` that are internal, less those keep(name) keeps. */
export function internalHeaders(headers, keep = null) {
  const out = [];
  const names = ObjectKeys(headers);
  for (let i = 0; i < names.length; i++) if (isInternal(names[i]) && !(keep !== null && keep(names[i]))) out[out.length] = names[i];
  return out;
}

/** rawHeaders ([name, value, name, value, ...]) without the headers named (in lower case), in place. */
export function dropRaw(raw, names) {
  let kept = 0;
  for (let i = 0; i < raw.length; i += 2) {
    if (ArrayPrototypeIncludes(names, StringPrototypeToLowerCase(raw[i]))) continue;
    raw[kept] = raw[i];
    raw[kept + 1] = raw[i + 1];
    kept += 2;
  }
  raw.length = kept;
}

/**
 * Take the internal headers out of a request that Node parsed: out of headers, headersDistinct, and rawHeaders. Returns
 * their names.
 */
export function dropInternalHeaders(req, keep = null) {
  const { headers } = req;
  const dropped = internalHeaders(headers, keep);
  if (dropped.length === 0) return dropped;
  // Node makes headersDistinct when it is first read, from as many entries of rawHeaders as there were: read it before
  // any are taken out (an HTTP/2 request has none)
  const distinct = req.headersDistinct;
  dropRaw(req.rawHeaders, dropped);
  for (let i = 0; i < dropped.length; i++) {
    ReflectDeleteProperty(headers, dropped[i]);
    if (distinct) ReflectDeleteProperty(distinct, dropped[i]);
  }
  return dropped;
}
