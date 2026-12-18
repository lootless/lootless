// Type declarations for "lootless/testing" (src/testing.js). Hand-written; keep in sync with the runtime.
import type { Isolation } from './isolation.js';

/** Anything with a broker and an issuer, such as the result of createIsolation(). */
export type IsolationLike = Pick<Isolation, 'broker' | 'issuer'>;

export interface TestUser {
  readonly sub: string;
  /** Call a broker op as this user, with a capability for just that op. */
  call(op: string, args?: unknown): Promise<unknown>;
}

/** Call broker ops as `sub`, as a sandbox of that user would. `session` defaults to String(sub). */
export declare function asUser(iso: IsolationLike, sub: string | number, options?: { session?: string }): Readonly<TestUser>;

export interface CrossUserReport {
  ok: boolean;
  problems: string[];
}

export interface ResourceCrossUserCheck {
  /** A resource defined with broker.resource(). */
  resource: string;
  /** A valid create payload with at least one string of 3+ characters. */
  sample: { [column: string]: unknown };
  /** A valid update payload. Default: sample with its strings altered. */
  change?: { [column: string]: unknown };
  /** Default ['lootless-owner', 'lootless-other']. */
  users?: readonly [string, string];
}

export interface OpsCrossUserCheck<S = unknown> {
  /** Store data containing `marker` as `owner`; the result is passed to attempts and verify. */
  seed: (owner: Readonly<TestUser>, marker: string) => S | Promise<S>;
  /** Run as the other user; a result containing the marker is a leak. */
  attempts: ReadonlyArray<{ op: string; args?: { readonly [key: string]: unknown } | ((seeded: S) => unknown) }>;
  /** Return true if the owner's data is intact, or a description of what changed. */
  verify?: (owner: Readonly<TestUser>, seeded: S) => boolean | string | Promise<boolean | string>;
  users?: readonly [string, string];
}

/** Seed data as one user, then try to reach or change it as another. */
export declare function checkCrossUser(iso: IsolationLike, check: ResourceCrossUserCheck): Promise<CrossUserReport>;
export declare function checkCrossUser<S>(iso: IsolationLike, check: OpsCrossUserCheck<S>): Promise<CrossUserReport>;
