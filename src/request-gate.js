// Checks of a request that hold for any server: what has two readings is refused, and headers that only a proxy or a
// framework sets are not taken from a client. Shield (in front of an app) and the Lootless server (inside one) ask here,
// so that neither accepts what the other refuses.
//
// These read what Node has parsed. They do not parse the raw bytes again: a second parser that reads a request
// differently is what request smuggling needs.

/** Why a request is refused: the status and message for the client, the event and its detail for the log. */
export class Refusal {
  constructor(status, message, event, detail) {
    this.status = status;
    this.message = message;
    this.event = event;
    this.detail = detail;
  }
}

/** Where the body ends must have one reading, whatever parser is in front of this server or behind it. Null when it has. */
export function checkFraming(headers) {
  const te = headers['transfer-encoding'];
  const cl = headers['content-length'];
  if (te !== undefined && cl !== undefined) return new Refusal(400, 'Bad request', 'smuggling_rejected', 'content-length with transfer-encoding');
  if (te !== undefined && te.toLowerCase() !== 'chunked') return new Refusal(400, 'Bad request', 'smuggling_rejected', 'transfer-encoding');
  if (cl !== undefined && !/^\d{1,15}$/.test(cl)) return new Refusal(400, 'Bad request', 'smuggling_rejected', 'content-length');
  return null;
}

const badPath = (detail) => new Refusal(400, 'Bad path', 'bad_path', detail);

/**
 * The request target as { segments, search }: the path's segments decoded, and the query as it was sent. A Refusal when
 * the path can be read in more than one way: it is not normalized, so no two readers can disagree about what was asked for.
 */
export function parseTarget(rawUrl, { maxUrl = 8192, allowSemicolon = false } = {}) {
  if (typeof rawUrl !== 'string' || !rawUrl.startsWith('/') || rawUrl.length > maxUrl) return new Refusal(400, 'Bad request target', 'bad_path');
  // a request target has no fragment: an app that cuts it off (Express) would route /admin#x to /admin
  if (rawUrl.includes('#')) return badPath('fragment');
  const q = rawUrl.indexOf('?');
  const rawPath = q === -1 ? rawUrl : rawUrl.slice(0, q);
  if (/%2f|%5c|%00/i.test(rawPath) || rawPath.includes('\\')) return badPath('encoded separator');
  if (!allowSemicolon && rawPath.includes(';')) return badPath('semicolon');
  const segments = rawPath === '/' ? [] : rawPath.slice(1).split('/');
  if (segments.length && segments[segments.length - 1] === '') segments.pop(); // a trailing slash
  for (let i = 0; i < segments.length; i++) {
    let seg;
    try {
      seg = decodeURIComponent(segments[i]);
    } catch {
      return badPath('encoding');
    }
    const bare = seg.split(';', 1)[0]; // "..;x" is ".." to servers that cut path parameters off (Tomcat)
    if (seg === '' || bare === '.' || bare === '..' || /[\x00-\x1f\x7f]/.test(seg)) return badPath('dot or empty segment');
    segments[i] = seg;
  }
  return { segments, search: q === -1 ? '' : rawUrl.slice(q + 1) };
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
/** Who a login proxy says the user is. */
const PROXY_USER = /^(x-)?(remote|webauth|auth-request)-(user|name|email|groups?)$/;

/** Letters, digits, and dashes: PHP, WSGI, and Rack read X_Real_IP and X-Real-IP, and some x.real.ip, as one name. */
export const isPlainName = (name) => /^[a-z0-9-]+$/.test(name);

/** What a header (its name in lower case) is, in any spelling that is read as its name: 'internal', 'forwarding', 'user', or null. */
export function headerKind(name) {
  const dashed = isPlainName(name) ? name : name.replace(/[^a-z0-9]/g, '-');
  if (INTERNAL.test(dashed)) return 'internal';
  if (FORWARDING.test(dashed)) return 'forwarding';
  if (PROXY_USER.test(dashed)) return 'user';
  return null;
}

/**
 * Take the internal headers out of a request that Node parsed: out of headers, headersDistinct, and rawHeaders. Returns
 * their names.
 */
export function dropInternalHeaders(req) {
  let dropped = null;
  for (const name of Object.keys(req.headers)) if (headerKind(name) === 'internal') (dropped ??= []).push(name);
  if (dropped === null) return [];
  // Node makes headersDistinct when it is first read, from as many entries of rawHeaders as there were: read it before
  // any are taken out
  const distinct = req.headersDistinct;
  const raw = req.rawHeaders;
  let kept = 0;
  for (let i = 0; i < raw.length; i += 2) {
    if (dropped.includes(raw[i].toLowerCase())) continue;
    raw[kept] = raw[i];
    raw[kept + 1] = raw[i + 1];
    kept += 2;
  }
  raw.length = kept;
  for (const name of dropped) {
    delete req.headers[name];
    delete distinct[name];
  }
  return dropped;
}
