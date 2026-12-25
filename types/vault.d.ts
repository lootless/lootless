// Type declarations for "lootless/vault" (src/vault.js). Hand-written; keep in sync with the runtime.
import type { Logger } from './index.js';

type Awaitable<T> = T | Promise<T>;

/** A user id or record id: a non-empty string or number, at most 256 characters as a string. */
export type VaultId = string | number;

/** A 32-byte key: a Buffer, or base64 (see generateVaultKey()). */
export type KeyMaterial = string | Buffer;

export type VaultErrorReason =
  | 'malformed'
  | 'open_failed'
  | 'no_key'
  | 'malformed_key'
  | 'unknown_kek'
  | 'key_unwrap_failed'
  | 'key_forgotten'
  | 'undeclared_field'
  | 'not_indexed'
  | 'write_only'
  | 'not_write_only'
  | 'attest_unavailable'
  | 'too_large'
  | 'rate_limited'
  | 'bad_request'
  | 'unknown_op'
  | 'unknown_recipient'
  | 'unknown_signer'
  | 'bad_signature'
  | 'distrusted'
  | 'keyd_unavailable'
  | 'keyd_auth_failed'
  | 'keyd_timeout'
  | 'closed';

export declare class VaultError extends Error {
  constructor(reason: string, options?: { status?: number; detail?: string });
  /** A VaultErrorReason; reasons relayed from a key server are passed through as strings. */
  reason: VaultErrorReason | (string & {});
  /** HTTP-style status. Default 500. */
  status: number;
}

/** A new random 32-byte key, base64. For KEKs, the index key, and the key server token. */
export declare function generateVaultKey(): string;

/** Key pair for write-only fields: the public key goes to the app, the private key only to the reader. */
export declare function generateSealingKeyPair(): { publicKey: `lpk1.${string}`; privateKey: `lsk1.${string}` };

/** Key pair for the key server's signatures on write-only values: signingKey to the key server, verifyKey to readers. */
export declare function generateSigningKeyPair(): { signingKey: `las1.${string}`; verifyKey: `lav1.${string}` };

/** Where wrapped (encrypted) per-user keys are stored, usually the app's database. Wrapped keys are not secret. */
export interface KeyStore {
  get(sub: string): Awaitable<string | null | undefined>;
  /** Store `wrapped` unless the user already has a key; return the stored one (first writer wins). */
  create(sub: string, wrapped: string): Awaitable<string>;
  replace(sub: string, wrapped: string): Awaitable<unknown>;
  /**
   * Delete the user's key if it is still `wrapped` (DELETE ... WHERE user_id = ? AND wrapped = ?). Another instance may
   * have stored a new key for a returning user since it was read: deleting that one loses what it sealed.
   */
  delete(sub: string, wrapped: string): Awaitable<unknown>;
}

/** In-memory key store for tests and development. */
export declare function memoryKeyStore(): KeyStore & {
  get(sub: string): Promise<string | null>;
  create(sub: string, wrapped: string): Promise<string>;
  replace(sub: string, wrapped: string): Promise<void>;
  delete(sub: string, wrapped?: string): Promise<void>;
  entries(): Array<[string, string]>;
};

export interface VaultKey {
  /** [A-Za-z0-9_-]{1,32} */
  id: string;
  key: KeyMaterial;
}

export interface FieldOptions {
  /** Allow blind-index lookups (needs indexKey). Default false. */
  index?: boolean;
  /** Applied to the value before indexing. */
  normalize?: 'trim' | 'lowercase' | 'email' | ((value: string) => unknown);
  /** Pad plaintext to a multiple of this many bytes. */
  pad?: number;
}

/** Field declarations by name ("table.column"). */
export type FieldDeclarations = { [field: string]: FieldOptions | null | undefined };

export interface CacheOptions {
  /** Default 10000. */
  max?: number;
  /** Default 300000. */
  ttlMs?: number;
}

export interface SigningKey {
  /** [A-Za-z0-9_-]{1,32} */
  id: string;
  /** las1.… from generateSigningKeyPair(). */
  key: string;
}

export interface WriteOnlyOptions {
  /** Recipient id → public sealing key (lpk1.…). */
  recipients: { [id: string]: string };
  /** At least one field. A field may not also appear in `fields`. */
  fields: { [field: string]: { recipient: string; pad?: number } };
}

export type VaultEvent =
  | { type: 'vault_open_failed'; reason: string; sub: string | undefined; field: string | undefined }
  | { type: 'vault_key_forgotten'; sub: string }
  | { type: 'vault_key_rewrapped'; sub: string; from: string | undefined };

interface VaultCommonOptions {
  store: KeyStore;
  /** Wrapped-key cache (and, with local keys, the unwrapped-key cache). */
  cache?: CacheOptions;
  onEvent?: (event: VaultEvent) => void;
  /** Default NODE_ENV, else 'production'. Anything but 'development' or 'test' is production: local keys then need unsafeLocal. */
  env?: string;
}

interface VaultLocalBase extends VaultCommonOptions {
  /** KEKs, current first. */
  keys: readonly VaultKey[];
  /** Required when a field has index: true. */
  indexKey?: KeyMaterial;
  fields: FieldDeclarations;
  /** Accept keys in the app process in production. */
  unsafeLocal?: boolean;
  remote?: undefined;
}

/** Keys in this process (development, or production with unsafeLocal). Write-only fields need `signing`. */
export type VaultLocalOptions =
  | (VaultLocalBase & { writeOnly?: undefined; signing?: SigningKey })
  | (VaultLocalBase & { writeOnly: WriteOnlyOptions; signing: SigningKey });

/** Keys on a key server (startKeyServer). Key material and field declarations belong to the key server. */
export interface VaultRemoteOptions extends VaultCommonOptions {
  remote: {
    socketPath: string;
    /** Shared 32-byte token. */
    token: KeyMaterial;
    /** Default 5000. */
    timeoutMs?: number;
  };
  writeOnly?: WriteOnlyOptions;
  keys?: undefined;
  indexKey?: undefined;
  fields?: undefined;
  unsafeLocal?: undefined;
  signing?: undefined;
}

export type VaultOptions = VaultLocalOptions | VaultRemoteOptions;

/** A vault limited to one user's values. Broker ops receive one scoped to their caller. */
export interface ScopedVault {
  /** Encrypt a JSON-serializable value bound to this user, field, and record. null stays null. */
  seal(field: string, recordId: VaultId, value: null): Promise<null>;
  seal(field: string, recordId: VaultId, value: unknown): Promise<string>;
  /** Decrypt a value sealed for this user, field, and record. Throws VaultError otherwise. */
  open(field: string, recordId: VaultId, envelope: null): Promise<null>;
  open(field: string, recordId: VaultId, envelope: string | null): Promise<unknown>;
  /** Blind index (same for every user). */
  index(field: string, value: string | number | boolean | bigint): Promise<string>;
}

/** Per-user field encryption. Create with createVault(). */
export declare class Vault {
  constructor(options: VaultOptions);
  /** A vault that seals and opens values of user `sub` only. */
  for(sub: VaultId): Readonly<ScopedVault>;
  /** Blind index for equality lookups on a field declared with index: true. */
  index(field: string, value: string | number | boolean | bigint): Promise<string>;
  /** Crypto-shredding: delete the user's key; their values become unreadable everywhere. Not for write-only fields. */
  forget(sub: VaultId): Promise<void>;
  /** Re-wrap the user's key under the current KEK. */
  rewrap(sub: VaultId): Promise<void>;
  close(): Promise<void>;
}

/**
 * Create a vault.
 *   createVault({ remote: { socketPath, token }, store })                       // production
 *   createVault({ keys: [{ id: 'k1', key }], fields: { 'notes.text': {} }, store, env: 'development' })
 */
export declare function createVault(options: VaultOptions): Vault;

export interface KeyServerLimits {
  /** Distinct users per minute. Default 1000. */
  usersPerMinute?: number;
  /** Default 1000. */
  opsPerUserPerMinute?: number;
  /** Forgotten keys the server refuses while it runs; past it, forget() fails (forgotten_full). Default 1000000. */
  forgottenKeys?: number;
  /** Default 6000. */
  indexPerMinute?: number;
}

export type KeyServerEvent =
  | { type: 'vault_rate_limited'; kind: 'users' | 'user' | 'index'; sub?: string }
  | { type: 'vault_keyd_auth_failed'; reason?: undefined }
  | { type: 'vault_keyd_frame_rejected'; reason?: undefined }
  /** The connections together held more memory than the key server allows them; one was ended */
  | { type: 'vault_keyd_overloaded'; reason?: undefined }
  /** The key server reports at most 100 of each in a minute: how many more there were */
  | { type: 'vault_keyd_auth_failed' | 'vault_keyd_frame_rejected' | 'vault_keyd_overloaded'; reason: 'not_reported'; count: number }
  | { type: 'vault_open_failed'; reason: string; sub: unknown; field: unknown }
  /** After a minute with more than 100 of these: how many were not reported */
  | { type: 'vault_open_failed'; reason: 'not_reported'; count: number; sub?: undefined; field?: undefined };

export interface KeyServerOptions {
  socketPath: string;
  /** Shared 32-byte token (the app passes the same one in remote.token). */
  token: KeyMaterial;
  keys: readonly VaultKey[];
  indexKey?: KeyMaterial;
  fields: FieldDeclarations;
  limits?: KeyServerLimits;
  cache?: CacheOptions;
  onEvent?: (event: KeyServerEvent) => void;
  logger?: Logger;
  /** Default 64. */
  maxConnections?: number;
  /** Needed to sign write-only values. */
  signing?: SigningKey;
  /** When set, only these fields may be signed. */
  writeOnlyFields?: readonly string[];
}

/** Run the key server (a separate process that holds every key). */
export declare function startKeyServer(options: KeyServerOptions): Promise<{ close(): Promise<void> }>;

export interface SealedReaderOptions {
  /** Recipient id → private sealing key (lsk1.…). */
  keys: { [id: string]: string };
  /** Signer id → the key server's verify key (lav1.…). Required: unsigned values are refused. */
  verifyKeys: { [id: string]: string };
  /** Refuse values signed in these windows (Dates or ms since epoch). */
  distrust?: ReadonlyArray<{ from: Date | number; to: Date | number }>;
}

export interface SealedReader {
  /** Verify and decrypt a write-only value (synchronous). Note the argument order: field, record, user, envelope. */
  open(field: string, recordId: VaultId, sub: VaultId, envelope: null): null;
  open(field: string, recordId: VaultId, sub: VaultId, envelope: string | null): unknown;
}

/** Opens write-only values. Run it where the app is not (a back-office job). */
export declare function createSealedReader(options: SealedReaderOptions): Readonly<SealedReader>;
