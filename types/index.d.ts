// Type declarations for "lootless" (src/index.js). Hand-written; keep in sync with the runtime.
import type { IncomingHttpHeaders, IncomingMessage, Server, ServerResponse } from 'node:http';

// ───────────────────────── helpers ─────────────────────────

type Simplify<T> = { [K in keyof T]: T[K] } & {};
type Awaitable<T> = T | Promise<T>;

/** What the runtime calls on a logger. Every method is optional (`logger.warn?.(...)`). */
export interface Logger {
  info?(...args: unknown[]): void;
  warn?(...args: unknown[]): void;
  error?(...args: unknown[]): void;
}

// ───────────────────────── validation ─────────────────────────

declare const OUTPUT: unique symbol;
declare const OPTIONAL: unique symbol;

/**
 * A validator built with `s.*`. `T` is the validated output type; `Opt` is true after `.optional()`.
 * The runtime class is not exported: create schemas with `s.*` only.
 */
export interface Schema<T = unknown, Opt extends boolean = false> {
  /** Type-only marker for the output type. Does not exist at runtime. */
  readonly [OUTPUT]?: T;
  /** Type-only marker for optionality. Does not exist at runtime. */
  readonly [OPTIONAL]?: Opt;
  /** The value may be missing (or `''` in query, params, and form bodies); the key is then left out of the result. */
  optional(): Schema<T, true>;
  /**
   * Use `value` when the input is missing. A function is called each time. The default is not validated.
   * The output key is always present (unless the default is `undefined`).
   */
  default(value: T | (() => T)): Schema<T, false>;
}

/** Shorthand object schema: `{ key: Schema }`. Nested shapes are allowed and become `s.object(...)`. */
export interface Shape {
  readonly [key: string]: SchemaLike;
}

/** A schema, or a shape (`{ key: Schema }`) that the runtime turns into `s.object(shape)`. */
export type SchemaLike = Schema<any, boolean> | Shape;

type OptionalKeys<S> = { [K in keyof S]: S[K] extends Schema<any, true> ? K : never }[keyof S];
type InferShape<S> = Simplify<
  { -readonly [K in Exclude<keyof S, OptionalKeys<S>>]: Infer<S[K]> } & { -readonly [K in OptionalKeys<S>]?: Infer<S[K]> }
>;

/** The validated output type of a schema or shape. */
export type Infer<S> = S extends Schema<infer T, any> ? T : S extends Shape ? InferShape<S> : never;

export interface StringOptions {
  /** Minimum length after trimming. Default 0. */
  min?: number;
  /** Maximum length after trimming. Default 1000. */
  max?: number;
  /** Must match (tested after trimming). */
  pattern?: RegExp;
  /** Trim whitespace first. Default true. */
  trim?: boolean;
}

export interface NumberOptions {
  /** Default -Number.MAX_SAFE_INTEGER. */
  min?: number;
  /** Default Number.MAX_SAFE_INTEGER. */
  max?: number;
  /** Require a safe integer. Default false. */
  int?: boolean;
}

export interface ArrayOptions {
  /** Default 0. */
  min?: number;
  /** Default 100. */
  max?: number;
}

export interface ObjectOptions {
  /** 'reject' (default): unknown keys are validation errors. 'strip': they are dropped. */
  unknown?: 'reject' | 'strip';
}

/** Schema builders. Unknown object fields are rejected, strings are capped at 1000 characters by default. */
export declare const s: {
  string(options?: StringOptions): Schema<string>;
  number(options?: NumberOptions): Schema<number>;
  int(options?: Omit<NumberOptions, 'int'>): Schema<number>;
  boolean(): Schema<boolean>;
  /** One of the listed values (compared with `===`). Query and form values are strings, so list strings there. */
  enum<const V extends readonly unknown[]>(values: V): Schema<V[number]>;
  enum<V>(values: Iterable<V>): Schema<V>;
  array<I extends SchemaLike>(item: I, options?: ArrayOptions): Schema<Infer<I>[]>;
  object<S extends Shape>(shape: S, options?: ObjectOptions): Schema<InferShape<S>>;
  /** A string of at most 254 characters with one "@" and a dot in the domain. */
  email(): Schema<string>;
  /** An RFC 4122 UUID string (versions 1-8). */
  uuid(): Schema<string>;
};

export interface ValidationIssue {
  /** Dotted path of the field, or "(root)". */
  path: string;
  message: string;
}

/** Thrown by `validate()`; the app answers 400 with `{ error: 'invalid_input', issues }`. */
export declare class ValidationError extends Error {
  constructor(issues: ValidationIssue[]);
  /** At most 20 issues. Messages never echo the input. */
  issues: ValidationIssue[];
}

export interface ValidateOptions {
  /** Convert strings to numbers/booleans and single values to arrays (query/form semantics). Default false. */
  coerce?: boolean;
}

/** Validate `value` and return only the declared fields. Throws `ValidationError`. */
export declare function validate<S extends SchemaLike>(schema: S, value: unknown, options?: ValidateOptions): Infer<S>;

// ───────────────────────── HTML ─────────────────────────

declare const SAFE_HTML: unique symbol;

/** Escaped markup produced by `html`, `unsafeRaw`, or `jsonScript`. Cannot be constructed directly. */
export interface SafeHtml {
  /** Type-only brand. Does not exist at runtime. */
  readonly [SAFE_HTML]: true;
  toString(): string;
}

/**
 * Auto-escaping HTML template tag. Interpolation is allowed in text and quoted attribute values only; anything else
 * (tag names, unquoted values, event handlers, `<script>`/`<style>` bodies, comments) throws a TypeError.
 * URL attributes get unsafe schemes replaced or rejected. Values: strings, numbers, SafeHtml, arrays of these;
 * null/undefined/false render nothing. Plain objects, functions, and promises throw.
 */
export declare function html(strings: TemplateStringsArray, ...values: unknown[]): SafeHtml;

/** Insert trusted markup without escaping. Dangerous, as the name says. */
export declare function unsafeRaw(markup: unknown): SafeHtml;

/** Return the URL, or '#' when its scheme is not http(s), mailto, or tel. Relative URLs pass through. */
export declare function safeUrl(url: unknown): string;

/** `<script type="application/json" id="...">` with safely serialized data (no `</script>` breakout). */
export declare function jsonScript(id: unknown, data: unknown): SafeHtml;

/** Escape `& < > " ' \``. */
export declare function escapeHtml(value: unknown): string;

export declare function isSafeHtml(value: unknown): value is SafeHtml;

// ───────────────────────── SQL ─────────────────────────

/** A value that can be bound as a parameter. Objects and arrays are refused (use `sql.in()` for lists). */
export type SqlScalar = string | number | boolean | bigint | null | Date | Uint8Array;

declare const SQL_IDENT: unique symbol;

/** A validated identifier from `sql.ident()`, quoted for the dialect when the query is rendered (`.text`: "name", `.mysql`: \`name\`). */
export interface SqlIdentifier {
  readonly [SQL_IDENT]: true;
  readonly name: string;
}

/** A query with bound parameters. The runtime class is not exported. */
export interface Sql {
  /** The text between parameters, identifiers in double quotes. Run a query with `.text` or `.mysql`, which quote identifiers for the dialect. */
  readonly chunks: string[];
  readonly params: SqlScalar[];
  /** PostgreSQL placeholders ($1, $2, ...). */
  readonly text: string;
  /** MySQL/SQLite placeholders (?). */
  readonly mysql: string;
  /** A copy of the bound values. */
  readonly values: SqlScalar[];
}

export interface SqlTag {
  /** Tagged template only: every interpolation becomes a bound parameter (nested `sql` fragments are spliced in). */
  (strings: TemplateStringsArray, ...values: Array<SqlScalar | Sql | SqlIdentifier>): Sql;
  /**
   * A table or column name (`name` or `schema.name`). When it comes from user input, pass the allowed names.
   * Throws a TypeError for invalid or unlisted names.
   */
  ident(name: string, allowed?: Iterable<string>): SqlIdentifier;
  /** `(?, ?, ...)` for a non-empty list of at most 1000 scalars. */
  in(list: readonly SqlScalar[]): Sql;
}

export declare const sql: SqlTag;

// ───────────────────────── errors ─────────────────────────

export interface LockdownExceptions {
  /**
   * Also refuse, in JavaScript, code generation (eval, Function), late loads of child_process, vm, worker_threads,
   * inspector and others, module hooks, and native bindings. Conflicts with libraries that compile at run time;
   * lootless-start refuses the same steps through Node and V8. The two options below are exceptions to it.
   */
  strict?: boolean;
  /** Keep eval / new Function (libraries that compile templates or validators). */
  allowCodeGeneration?: boolean;
  /** Modules that may still be loaded after startup (e.g. 'vm'). */
  allowModules?: readonly string[];
}

export interface LockdownOptions extends LockdownExceptions {
  /** 'enforce' refuses; 'report' logs what production would refuse. Default 'enforce'. */
  mode?: 'enforce' | 'report';
  log?: (line: string) => void;
}

export interface LockdownStatus {
  mode: 'enforce' | 'report';
  strict: boolean;
  allowCodeGeneration: boolean;
  allowModules: string[];
}

/** Lock this process down for the rest of its life (`app.listen()` does it). Idempotent; other options than the first call throw. */
export declare function lockdown(options?: LockdownOptions): LockdownStatus;
/** null until `lockdown()` has run. */
export declare function lockdownStatus(): LockdownStatus | null;

/** An HTTP error that is safe to show the client. 5xx messages are hidden unless `expose` is true. */
export declare class HttpError extends Error {
  constructor(status: number, message?: string, options?: { expose?: boolean });
  status: number;
  expose: boolean;
}

/** One configuration problem and, when there is one, a fix to copy. */
export interface ConfigProblem {
  readonly message: string;
  readonly fix?: string;
}

/**
 * Thrown by createApp, route registration, sandbox pools, and the policy loader: every problem found, at once, each
 * with a fix. The message lists them all.
 */
export declare class ConfigError extends Error {
  readonly name: 'ConfigError' | 'PolicyError';
  readonly code: 'ERR_LOOTLESS_CONFIG';
  readonly problems: readonly ConfigProblem[];
}

// ───────────────────────── cookies ─────────────────────────

export interface CookieOptions {
  /** Seconds (finite, at most 400 days: larger values are refused as probable milliseconds). */
  maxAge?: number;
  /** Default true. */
  httpOnly?: boolean;
  /** Default 'Lax'. 'None' requires a secure context. */
  sameSite?: 'Strict' | 'Lax' | 'None';
  /** Append an HMAC so `getSigned()` detects tampering. Default false. */
  signed?: boolean;
}

/**
 * Cookie jar. Names get the `__Host-` prefix over HTTPS (or `__Secure-` with `cookieDomain`); pass the bare name.
 * Cookies are HttpOnly, Secure (in production), SameSite=Lax, and Path=/ by default.
 */
export interface Cookies {
  get(name: string): string | undefined;
  /** The value of a cookie set with `signed: true`; undefined if missing, forged, or tampered with. */
  getSigned(name: string): string | undefined;
  /** `value` is converted with String(). Throws a TypeError for invalid names or sameSite values. */
  set(name: string, value: unknown, options?: CookieOptions): void;
  delete(name: string): void;
}

// ───────────────────────── context ─────────────────────────

/** Input when the route declares no schema: always an empty object (raw input is in `ctx.unsafe`). */
export type EmptyInput = { readonly [key: string]: undefined };

/** Route parameters from a path pattern: `:name` segments are strings, a trailing `*` is a string array. Without a schema, letters, digits, and `._~-`. */
export type PathParams<P extends string> = string extends P
  ? { [key: string]: string | string[] }
  : Simplify<{ [K in ParamNames<P>]: string } & ('*' extends PathSegments<P> ? { '*': string[] } : {})>;
type PathSegments<P extends string> = P extends `/${infer R}` ? SplitPath<R> : never;
type SplitPath<S extends string> = S extends `${infer H}/${infer T}` ? H | SplitPath<T> : S;
type ParamNames<P extends string> = PathSegments<P> extends infer S ? (S extends `:${infer N}` ? N : never) : never;

type InputOf<S> = [S] extends [undefined] ? EmptyInput : Infer<S>;
type ParamsOf<P extends string, S> = [S] extends [undefined] ? PathParams<P> : Infer<S>;

/** File type detected from magic bytes (the client's Content-Type is ignored). */
export type UploadType = 'image/png' | 'image/jpeg' | 'image/gif' | 'image/webp' | 'application/pdf' | 'application/zip' | 'text/plain';

export interface UploadedFile {
  readonly field: string;
  /** Server-generated UUID. Use it (not clientName) for storage paths. */
  readonly id: string;
  readonly type: UploadType;
  readonly size: number;
  /** Hex SHA-256 of the data. */
  readonly sha256: string;
  /** The client's file name without directories or control characters (≤ 200 chars). Metadata only, never a path. */
  readonly clientName: string;
  readonly data: Buffer;
}

export type RequestMethod = 'GET' | 'HEAD' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';

export interface UnsafeInput {
  /** Query string as parsed (repeated keys become arrays), before validation. */
  rawQuery: { [key: string]: string | string[] };
  /** Path parameters before validation. */
  rawParams: { [key: string]: string | string[] };
  /** Parsed body before validation (`{}` for GET/HEAD, form fields on upload routes). Set after the body is read. */
  rawBody: unknown;
  headers: IncomingHttpHeaders;
  /** Set any header, including protected ones. Bypasses the guard in `ctx.header()`. */
  setHeader(name: string, value: number | string | readonly string[]): ServerResponse;
}

/**
 * The request context passed to handlers. `params`, `query`, and `body` contain validated input only.
 * `U` is the authenticated user (`null` on public routes).
 */
export interface Context<U = unknown, P = EmptyInput, Q = EmptyInput, B = EmptyInput, A = U> {
  readonly req: IncomingMessage;
  readonly res: ServerResponse;
  readonly app: App<any>;
  readonly method: RequestMethod;
  /** Also sent as the X-Request-Id response header. */
  readonly requestId: string;
  /** CSP nonce for inline `<script nonce="${ctx.nonce}">` and `<style>`. */
  readonly nonce: string;
  /** Client address (rightmost X-Forwarded-For entry with trustProxy). */
  readonly ip: string;
  /** The value authenticate() returned; null on public routes and inside authenticate(). */
  user: U;
  params: P;
  query: Q;
  body: B;
  /** Uploaded files (upload routes only; otherwise empty). */
  files: readonly UploadedFile[];
  cookies: Cookies;
  /** Raw, unvalidated input. Dangerous, as the name says. */
  unsafe: UnsafeInput;
  /** True once the response has been sent. */
  readonly sent: boolean;
  status(code: number): this;
  /** Set a response header. Throws for protected headers (CSP, HSTS, Set-Cookie, ...). */
  header(name: string, value: number | string | readonly string[]): this;
  /** Send html`...` output. Raw strings throw a TypeError. */
  html(content: SafeHtml, status?: number): void;
  /** Send JSON (serialized without `<`, `>`, `&` so it is safe to embed). */
  json(data: unknown, status?: number): void;
  text(text: unknown, status?: number): void;
  /**
   * Redirect to a relative path or a host listed in `redirectHosts` (https, or http in development).
   * Anything else throws HttpError 400. Default status 303.
   */
  redirect(location: string | URL, status?: number): void;
  /** The CSRF token, issuing its cookie if needed. Send it as `_csrf` (form) or `X-CSRF-Token` (header). */
  csrfToken(): string;
  /**
   * The signed-in user, or null: on public routes runs authenticate() on demand (and sets ctx.user); on private
   * routes returns ctx.user. For pages that show a sign-in form to visitors and content to users.
   */
  authenticate(): Promise<Exclude<A, null | undefined | false> | null>;
}

/** The context seen by authenticate() and allow(): no user yet, and input not validated yet (empty objects). */
export type AuthContext = Context<null, EmptyInput, EmptyInput, EmptyInput>;

/**
 * What a handler may return: html`...` (sent as HTML), undefined (204), or any other value (sent as JSON).
 * Strings are refused at runtime; use `ctx.text()`. Returning nothing is fine after `ctx.json()` etc.
 */
export type HandlerResult = SafeHtml | object | number | boolean | null | undefined | void;

export type Handler<U = unknown, P = EmptyInput, Q = EmptyInput, B = EmptyInput, A = U> = (
  ctx: Context<U, P, Q, B, A>,
) => HandlerResult | Promise<HandlerResult>;

// ───────────────────────── options ─────────────────────────

export interface RateLimitOptions {
  /** Default 60000. */
  windowMs?: number;
  /** Requests per window per client (IPv6 grouped by /64). App default 300. */
  max?: number;
  /** Cap on clients counted in this process's memory (the default store, and the fallback of a shared one). Default 100000. */
  maxKeys?: number;
  /**
   * Where requests are counted. Default: this process's memory (one limit per instance). A store shared by every
   * instance (Redis, a database) makes one limit of all of them. Keys are `lootless:<scope>:<client>`.
   */
  store?: RateLimitStore;
  /** How long to wait for the store, at most 60000; past it, or when it fails, this process counts instead. Default 100. */
  storeTimeoutMs?: number;
}

/** Counts requests in fixed windows. */
export interface RateLimitStore {
  /** Add one request to the key's current window: the requests so far in it, and milliseconds until it ends. */
  increment(key: string, windowMs: number): { count: number; resetMs: number } | Promise<{ count: number; resetMs: number }>;
}

/** The default store: this process's memory, at most maxKeys clients per window length (the oldest windows go first). */
export class MemoryStore implements RateLimitStore {
  constructor(options?: { maxKeys?: number });
  increment(key: string, windowMs: number): { count: number; resetMs: number };
}

export type CorsMethod = 'GET' | 'HEAD' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';

export interface CorsOptions {
  /** Exact origins (`https://host[:port]`), or `['*']` alone without credentials. */
  origins: readonly string[];
  credentials?: boolean;
  /** Default GET, POST, PUT, PATCH, DELETE. */
  methods?: readonly (CorsMethod | Lowercase<CorsMethod>)[];
  /** Allowed request headers. Default content-type, authorization, x-csrf-token. */
  headers?: readonly string[];
  /** Preflight cache in seconds, at most 86400. Default 600. */
  maxAge?: number;
}

export type SecurityEvent = {
  method: string | undefined;
  /** First 200 characters of the request URL. */
  url: string;
  ip: string | undefined;
} & (
  | { type: 'invalid_host'; host: string }
  /** A path that can be read in more than one way: an encoded separator, a dot or empty segment, a fragment. */
  | { type: 'bad_path'; reason?: string }
  /** Content-Length and Transfer-Encoding together, or one of them in a form that parsers read differently. */
  | { type: 'smuggling_rejected'; reason: string }
  /** Headers that only a framework or a proxy sets (x-middleware-*, x-original-url, method overrides) were taken out of the request. */
  | { type: 'header_stripped'; headers: string }
  | { type: 'csrf_rejected'; reason: 'cross_site' | 'origin_mismatch' | 'token' }
  | { type: 'forbidden'; route: string }
  /** An outbound connection refused by egress; method, url, and ip are those of the request that made it, if any. */
  | { type: 'egress_refused'; host: string; address: string; port: number; reason: string }
  /** A response contained one of the app's secrets (named, never the value; the URL is redacted). */
  | { type: 'secret_leak'; secret: string }
  /** A client reached a limit: the first refusal of each window, not every one. */
  | { type: 'rate_limited' }
  /** The shared rate-limit store failed or answered late: this process counted the request (at most every 10 s). */
  | { type: 'rate_limit_store_error'; error: string }
  | { type: 'open_redirect_blocked' }
);

export interface AppOptions<U = unknown> {
  /** Default `process.env.NODE_ENV`, else 'production'. Only 'development' enables development mode. */
  env?: string;
  /** At least 32 bytes. Required outside development (a random one is used in development). */
  secret?: string | Buffer;
  /** Accepted Host header values (with port if not default). Required outside development. */
  allowedHosts?: readonly string[];
  /**
   * Return the user for the request, or a falsy value (null, undefined, false, 0, '') for anonymous (401 on private
   * routes). Required as soon as any route is private (the default). Isolated routes need a user with an `id`.
   */
  authenticate?: (ctx: AuthContext) => Awaitable<U | null | undefined | false>;
  limits?: {
    /** Body bytes. Default 102400. */
    body?: number;
    /** Query/form parameters. Default 100. */
    params?: number;
  };
  /** App-wide rate limit (default 300 requests per minute per client), or false to disable. */
  rateLimit?: RateLimitOptions | false;
  /**
   * CSP directive overrides: a value (or list) replaces the directive, false removes it.
   * `{nonce}` is replaced with the request's nonce source.
   */
  csp?: { [directive: string]: string | readonly string[] | false };
  /** Default 'enforce'. 'report-only' is for migrations. */
  cspMode?: 'enforce' | 'report-only';
  /** Share cookies with subdomains (uses `__Secure-` instead of `__Host-`). Must cover every allowed host. */
  cookieDomain?: string;
  cors?: CorsOptions;
  /** Trust X-Forwarded-For/-Proto from a reverse proxy. Only `true` enables it. */
  trustProxy?: boolean;
  /** Hosts `ctx.redirect()` may send users to. */
  redirectHosts?: readonly string[];
  /** Default console. */
  logger?: Logger;
  /** Default: logged with logger.warn. */
  onSecurityEvent?: (event: SecurityEvent) => void;
  /**
   * What `listen()` locks down in this process: by default prototype pollution and code loaded from data: or http: URLs
   * (refused in every environment but test). `{ strict: true }` adds the JavaScript-level refusals (see
   * LockdownExceptions), enforced in production and reported in development. `false` turns it off.
   */
  lockdown?: boolean | LockdownExceptions;
  /**
   * Where `listen()` lets this process connect. Default: cloud metadata and link-local addresses refused in production,
   * reported in development, off in test. `{ allow }` refuses everything not listed. `false` turns it off.
   */
  egress?: boolean | EgressOptions;
  /**
   * Responses that contain one of the app's secrets (its key, secret-named environment variables, URL passwords, `values`)
   * are reported as secret_leak, and logs have them redacted. `block: true` also replaces responses that carry an
   * unguessable one (the key or `values`) with a 500. On outside test; `false` turns it off.
   */
  secrets?: boolean | { values?: readonly (string | Buffer)[]; env?: boolean; block?: boolean };
  /** Log host findings (root, writable code, inspector, no permission model, a Node with known vulnerabilities) when listening. Default: on in production. */
  hostChecks?: boolean;
}

export interface HostFinding {
  check: 'root' | 'writable_code' | 'inspector' | 'sigusr1' | 'permission_model' | 'node_version';
  level: 'warn' | 'info';
  message: string;
}

/** What this process can do on its machine that would turn a bug in Node into a full compromise. */
export declare function hostChecks(options?: { entry?: string | null; execArgv?: readonly string[]; nodeOptions?: string; getuid?: (() => number) | null; permission?: unknown; version?: string; advisories?: { mode?: 'report' | 'enforce' | 'off'; except?: readonly string[] } }): HostFinding[];

export interface EgressOptions {
  /**
   * Destinations to allow; everything else is refused: host names ("api.example.com"), subdomains ("*.example.com"),
   * IPs and CIDR ranges ("10.0.0.0/8"), each with an optional port ("db.internal:5432", "[::1]:6379").
   */
  allow?: readonly string[];
  /**
   * Allow the cloud metadata service (for SDKs that take credentials from the instance), keeping the rest of the policy.
   * With AWS, require IMDSv2 and a hop limit of 1.
   */
  allowMetadata?: boolean;
}

/** Check the outbound TCP and UDP connections of this thread and of worker threads created after it (`app.listen()` does it). Idempotent; other options than the first call throw. */
export declare function guardEgress(options?: EgressOptions & { mode?: 'enforce' | 'report'; log?: (line: string) => void; onRefused?: (info: { host: string; address: string; port: number; reason: string }) => void }): void;
/** null until `guardEgress()` has run. */
export declare function egressStatus(): { allow: string[] | null; allowMetadata: boolean; mode: 'enforce' | 'report' } | null;

export interface UploadOptions {
  /** Allowed types, detected from file content. Required, non-empty. */
  types: readonly UploadType[];
  /** Default 1. */
  maxFiles?: number;
  /** Default 5 MiB. */
  maxFileBytes?: number;
  /** Non-file fields. Default 50. */
  maxFields?: number;
}

/** One sandbox run, as the app hands it to a pool (see lootless/isolation). */
export interface PoolJob {
  /** Only `user.id` reaches the sandbox. */
  user: { readonly id: string | number };
  session: string;
  handler: string;
  ops: readonly string[];
  request: object;
}

/** The parts of a sandbox pool an isolated route uses. `iso.pool()`, `iso.cells()`, and `iso.wasm()` all fit. */
export interface IsolatedRoutePool {
  run(job: PoolJob): Promise<unknown>;
  accessOf(op: string): 'read' | 'write' | undefined;
  release(session: string): void;
  readonly tier?: string;
  describeOp?(op: string): { access: 'read' | 'write'; scope: 'owner' | 'shared'; resource?: string; id?: string } | undefined;
  opNames?(): string[];
}

interface IsolateOptionsBase {
  pool: IsolatedRoutePool;
  /** Name of the exported handler in the pool's module. */
  handler: string;
  /** Broker ops this route may call. GET routes may only hold read ops. */
  ops: readonly string[];
}

/**
 * Run the route in a sandbox. The sandbox's return value is always sent as JSON.
 * Default isolation unit: the user id. `fresh: true`: a disposable sandbox per request.
 * `session(ctx)`: a custom unit (never let two users share one). `fresh` and `session` cannot be combined.
 */
export type IsolateOptions<U = unknown, P = EmptyInput, Q = EmptyInput, B = EmptyInput> = IsolateOptionsBase &
  ({ fresh?: boolean; session?: undefined } | { fresh?: false; session: (ctx: Context<U, P, Q, B>) => unknown });

interface RouteOptionsBase<Pa, Q, B> {
  /** Path parameter schema (values coerced from strings). Without it, each parameter must match [A-Za-z0-9._~-]{1,200}. */
  params?: Pa;
  /** Query schema (coerced from strings). Undeclared keys are dropped; with a shape. */
  query?: Q;
  /** Body schema (unknown fields rejected). JSON, or form/multipart fields (coerced). */
  body?: B;
  /** Only `false` is accepted: turn off the CSRF check (e.g. for webhooks with their own signature). */
  csrf?: false;
  /** Per-route rate limit, in addition to the app-wide one. */
  rateLimit?: RateLimitOptions;
  /** Body size limit in bytes for this route. Above the app's own (limits.body), or above 1 MiB, authenticate() runs before the body is read. */
  bodyLimit?: number;
  /** Accept multipart/form-data file uploads (POST/PUT/PATCH/DELETE only). */
  upload?: UploadOptions;
}

/** Options for a public route: no authentication, `ctx.user` is null. */
export interface PublicRouteOptions<Pa = undefined, Q = undefined, B = undefined> extends RouteOptionsBase<Pa, Q, B> {
  public: true;
  allow?: undefined;
  isolate?: undefined;
}

/** Options for a private route (the default): authenticate() must return a user. */
export interface PrivateRouteOptions<U = unknown, Pa = undefined, Q = undefined, B = undefined> extends RouteOptionsBase<Pa, Q, B> {
  public?: undefined;
  /** Authorize the user: only a result of exactly `true` lets the request through (else 403). Runs before validation. */
  allow?: (user: U, ctx: AuthContext) => Awaitable<boolean>;
  isolate?: undefined;
}

/** Options for an isolated route: the handler runs in a sandbox, so no local handler is passed. */
export interface IsolatedRouteOptions<U = unknown, Pa = undefined, Q = undefined, B = undefined, Path extends string = string>
  extends RouteOptionsBase<Pa, Q, B> {
  public?: undefined;
  allow?: (user: U, ctx: AuthContext) => Awaitable<boolean>;
  /** The sandbox is keyed by the user's id: authenticate() must return an object with an id for isolated routes: a non-empty
   *  string, a number, a bigint, or an object with a toString of its own (Mongo's ObjectId; another class: pass its text). Any other is refused, since users
   *  would share one. The handler gets a number as it is, and the text of any other. */
  isolate: U extends { id: string | number | bigint | { toHexString(): string } } ? IsolateOptions<U, ParamsOf<Path, Pa>, InputOf<Q>, InputOf<B>> : never;
}

type NoBody<O> = Omit<O, 'body' | 'upload'> & { body?: undefined; upload?: undefined };

export type RouteMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';

/** Route registration for methods that may carry a body. */
interface BodyRouteMethod<U> {
  <Path extends string, Pa extends SchemaLike | undefined = undefined, Q extends SchemaLike | undefined = undefined, B extends SchemaLike | undefined = undefined>(
    path: Path,
    options: PublicRouteOptions<Pa, Q, B>,
    handler: Handler<null, ParamsOf<Path, Pa>, InputOf<Q>, InputOf<B>, U>,
  ): App<U>;
  <Path extends string, Pa extends SchemaLike | undefined = undefined, Q extends SchemaLike | undefined = undefined, B extends SchemaLike | undefined = undefined>(
    path: Path,
    options: PrivateRouteOptions<U, Pa, Q, B>,
    handler: Handler<U, ParamsOf<Path, Pa>, InputOf<Q>, InputOf<B>>,
  ): App<U>;
  <Path extends string, Pa extends SchemaLike | undefined = undefined, Q extends SchemaLike | undefined = undefined, B extends SchemaLike | undefined = undefined>(
    path: Path,
    options: IsolatedRouteOptions<U, Pa, Q, B, Path>,
  ): App<U>;
  <Path extends string>(path: Path, handler: Handler<U, PathParams<Path>>): App<U>;
}

/** Route registration for GET (no body schema, no uploads; isolated GET routes may only hold read ops). */
interface GetRouteMethod<U> {
  <Path extends string, Pa extends SchemaLike | undefined = undefined, Q extends SchemaLike | undefined = undefined>(
    path: Path,
    options: NoBody<PublicRouteOptions<Pa, Q>>,
    handler: Handler<null, ParamsOf<Path, Pa>, InputOf<Q>, EmptyInput, U>,
  ): App<U>;
  <Path extends string, Pa extends SchemaLike | undefined = undefined, Q extends SchemaLike | undefined = undefined>(
    path: Path,
    options: NoBody<PrivateRouteOptions<U, Pa, Q>>,
    handler: Handler<U, ParamsOf<Path, Pa>, InputOf<Q>>,
  ): App<U>;
  <Path extends string, Pa extends SchemaLike | undefined = undefined, Q extends SchemaLike | undefined = undefined>(
    path: Path,
    options: NoBody<IsolatedRouteOptions<U, Pa, Q, undefined, Path>>,
  ): App<U>;
  <Path extends string>(path: Path, handler: Handler<U, PathParams<Path>>): App<U>;
}

/** Route registration with an explicit method (any case). GET routes with a body schema throw at runtime. */
interface AnyRouteMethod<U> {
  <Path extends string, Pa extends SchemaLike | undefined = undefined, Q extends SchemaLike | undefined = undefined, B extends SchemaLike | undefined = undefined>(
    method: RouteMethod | Lowercase<RouteMethod>,
    path: Path,
    options: PublicRouteOptions<Pa, Q, B>,
    handler: Handler<null, ParamsOf<Path, Pa>, InputOf<Q>, InputOf<B>, U>,
  ): App<U>;
  <Path extends string, Pa extends SchemaLike | undefined = undefined, Q extends SchemaLike | undefined = undefined, B extends SchemaLike | undefined = undefined>(
    method: RouteMethod | Lowercase<RouteMethod>,
    path: Path,
    options: PrivateRouteOptions<U, Pa, Q, B>,
    handler: Handler<U, ParamsOf<Path, Pa>, InputOf<Q>, InputOf<B>>,
  ): App<U>;
  <Path extends string, Pa extends SchemaLike | undefined = undefined, Q extends SchemaLike | undefined = undefined, B extends SchemaLike | undefined = undefined>(
    method: RouteMethod | Lowercase<RouteMethod>,
    path: Path,
    options: IsolatedRouteOptions<U, Pa, Q, B, Path>,
  ): App<U>;
  <Path extends string>(method: RouteMethod | Lowercase<RouteMethod>, path: Path, handler: Handler<U, PathParams<Path>>): App<U>;
}

// ───────────────────────── permissions report ─────────────────────────

export interface PermissionOp {
  op: string;
  access?: 'read' | 'write';
  scope?: 'owner' | 'shared';
  /** Set for ops generated by `broker.resource()`. */
  resource?: string;
  /** The resource's id column. */
  id?: string;
}

export interface PermissionRoute {
  method: RouteMethod;
  path: string;
  /** 'process' | 'cell' | 'wasm', or 'unknown' for a pool without a tier. */
  tier: string;
  handler: string;
  fresh: boolean;
  ops: PermissionOp[];
  warnings: string[];
}

export interface PermissionReport {
  routes: PermissionRoute[];
  /** Ops defined on a broker but granted to no route. */
  unused: string[];
}

// ───────────────────────── App ─────────────────────────

/**
 * A secure-by-default app: routes are private unless `{ public: true }`, state-changing requests need a CSRF token,
 * input reaches handlers only through schemas, and unknown options throw.
 */
export declare class App<U = unknown> {
  constructor(options?: AppOptions<U>);
  readonly env: string;
  /** True when env is 'development'. */
  readonly dev: boolean;
  readonly logger: Logger;

  route: AnyRouteMethod<U>;
  get: GetRouteMethod<U>;
  post: BodyRouteMethod<U>;
  put: BodyRouteMethod<U>;
  patch: BodyRouteMethod<U>;
  delete: BodyRouteMethod<U>;

  /**
   * Serve files under `dir` at `prefix/*` (public). Hidden files, path escapes, and symlink escapes are refused.
   * Like every wildcard route, it is tried after all other routes, whatever the registration order.
   */
  static(prefix: string, dir: string): this;

  /** The request listener (bound), for use with your own `http.createServer()`. */
  handle(req: IncomingMessage, res: ServerResponse): Promise<void>;

  /** What every isolated route may do, and what looks risky. */
  permissions(): PermissionReport;
  /** The permission report as text. Printed by listen() in development. */
  formatPermissions(): string;

  /** Start an HTTP server. Binds to 127.0.0.1:3000 by default; pass a host to listen externally. */
  listen(port?: number, host?: string): Promise<Server>;
}

/** Create an app. The user type is inferred from `authenticate`. */
export declare function createApp<U = unknown>(options?: AppOptions<U>): App<U>;
