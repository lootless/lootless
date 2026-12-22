// Type declarations for "lootless/shield" (src/shield.js). Hand-written; keep in sync with the runtime.
import type { IncomingMessage, Server, ServerResponse } from 'node:http';
import type { RateLimitOptions, Schema } from './index.js';

export type { RateLimitOptions, RateLimitStore } from './index.js';
export { MemoryStore, s } from './index.js';

export interface ShieldLimits {
  /** Body bytes. Default 1048576. */
  body?: number;
  /** Request target length. Default 8192. */
  url?: number;
  /** JSON nesting depth. Default 64. */
  jsonDepth?: number;
  /** Query/form parameters. Default 256. */
  queryParams?: number;
  /** Requests of one client at the upstream at once; more wait up to 10 s. Default 64, or no limit with `rateLimit: false`. */
  concurrent?: number;
}

export interface ShieldHeaders {
  /** Added when the app sets neither X-Frame-Options nor frame-ancestors. Default 'DENY'. */
  frameOptions?: 'DENY' | 'SAMEORIGIN' | false;
  /** Add HSTS on secure requests when missing. Only false disables it. */
  hsts?: boolean;
  /** Added when missing. Default 'strict-origin-when-cross-origin'; false (or '') disables it. Not validated. */
  referrerPolicy?: string | false;
  /** A single-line CSP added when the app sets none. */
  csp?: string;
  /** Send `csp` as Content-Security-Policy-Report-Only. */
  cspReportOnly?: boolean;
}

export interface ShieldCookies {
  /** Add Secure to Set-Cookie on secure requests. Only false disables it. */
  secure?: boolean;
  /** Added when a cookie has no SameSite. Default 'Lax'. */
  sameSite?: 'Lax' | 'Strict' | false;
}

export interface ShieldTimeouts {
  /** Default 10000. */
  headers?: number;
  /** Default 30000. */
  request?: number;
  /** Default 30000. */
  upstream?: number;
}

export interface ShieldEvent {
  type: string;
  ip: string;
  method: string | undefined;
  /** First 200 characters of the request URL. */
  path: string;
  detail?: unknown;
}

/** A schema as JSON (shield.json). */
export type ShieldJsonSchema = { optional?: boolean } & (
  /** `pattern` must match the whole value. */
  | { type: 'string'; min?: number; max?: number; pattern?: string }
  | { type: 'int' | 'number'; min?: number; max?: number }
  | { type: 'boolean' | 'email' | 'uuid' }
  | { type: 'enum'; values: readonly (string | number | boolean)[] }
  | { type: 'array'; items: ShieldSchema; min?: number; max?: number }
  /** unknown: 'strip' lets undeclared fields pass to the app. Default 'reject'. */
  | { type: 'object'; fields: { [field: string]: ShieldSchema }; unknown?: 'reject' | 'strip' }
);
export type ShieldSchema = Schema<any, any> | ShieldJsonSchema;

export interface ShieldRoute {
  /** The path's `:name` parameters. */
  params?: { [name: string]: ShieldSchema };
  /** Undeclared query parameters pass, unless one reads like a declared one (`id[$ne]`). */
  query?: { [name: string]: ShieldSchema };
  /** JSON or a form. Undeclared fields are refused. 'any': not checked. Without it, the route takes no body. */
  body?: ShieldSchema | { [field: string]: ShieldSchema } | 'any';
}

export interface ShieldOptions {
  /** The app: a plain http://host:port URL, or { socketPath }. Required. */
  upstream: string | URL | { socketPath: string };
  /** Required outside development. */
  allowedHosts?: readonly string[];
  /** Default NODE_ENV, else 'production'. 'development' and 'test' both count as development. */
  env?: string;
  /** Trust X-Forwarded-For/-Proto from a proxy in front of Shield. */
  trustProxy?: boolean;
  /** Default { max: 600 } per minute per client; false disables it. */
  rateLimit?: RateLimitOptions | false;
  limits?: ShieldLimits;
  /** Reject cross-site state-changing requests (Origin, Sec-Fetch-Site). Default true. */
  csrf?: boolean;
  /** Extra origins allowed by the CSRF check (exact https origins). */
  allowedOrigins?: readonly string[];
  paths?: { allowSemicolon?: boolean };
  /** Reject __proto__/constructor/prototype keys in query, JSON, and form bodies. Default true. */
  pollutionGuard?: boolean;
  /** Replace upstream 5xx bodies. Default true outside development. */
  hideErrors?: boolean;
  headers?: ShieldHeaders;
  cookies?: ShieldCookies;
  timeouts?: ShieldTimeouts;
  /** What each declared route takes, by method and path: `{ 'POST /api/users/:id': { params, query, body } }`. */
  routes?: { [methodAndPath: string]: ShieldRoute };
  /** 'report' logs what would be refused, and passes it. Default 'enforce'. */
  routesMode?: 'enforce' | 'report';
  /** Refuse paths that `routes` does not declare (404). Default false. */
  onlyDeclared?: boolean;
  /** Default: JSON lines on stderr. */
  onEvent?: (event: ShieldEvent) => void;
  /** Lock the process down when Shield listens (default outside development). `false` when Shield shares the process with other code. */
  lockdown?: boolean;
}

/** A hardening reverse proxy for apps you cannot rewrite. A filter, not isolation. */
export declare class Shield {
  constructor(options: ShieldOptions);
  /** Request listener: use with http.createServer(), or mount it in an existing server. */
  readonly handle: (req: IncomingMessage, res: ServerResponse) => Promise<void>;
  /** An http.Server running this shield, with slow-client timeouts set and upgrades refused. */
  createServer(): Server;
  /** Binds to 127.0.0.1 unless `host` is given. */
  listen(port?: number, host?: string): Promise<Server>;
}

export declare function createShield(options: ShieldOptions): Shield;
