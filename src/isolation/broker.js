// Data broker: the only path through which a sandbox reaches data.
// The sandbox has neither SQL nor DB credentials. It can only call narrow, pre-declared functions,
// and scope (whose data) is set by the signed capability's sub, not by any value the sandbox claims.
import { toSchema, validate } from '../validate.js';
import { CapabilityError } from './capability.js';
import { defineResource } from './resource.js';

const OP_NAME = /^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){0,3}$/;
const DEFINE_KEYS = new Set(['access', 'owner', 'shared', 'args']);

/** Refusals reported per session and minute: a sandbox can be refused thousands of times a second. */
const DENIALS = 20;
const MINUTE = 60_000;
const MAX_SESSIONS = 10_000;

export class BrokerError extends Error {
  constructor(reason, status = 403) {
    super(`broker: ${reason}`);
    this.reason = reason;
    this.status = status;
  }
}

export class Broker {
  #ops = new Map();
  #verifier;
  #audience;
  #onEvent;
  #vault;
  #denials = new Map(); // session → { at, n }

  constructor({ verifier, audience = 'data-broker', onEvent = () => {}, vault = null }) {
    this.#verifier = verifier;
    this.#vault = vault;
    this.#audience = audience;
    this.#onEvent = onEvent;
  }

  /**
   * broker.define('notes.list', { access: 'read', owner: (row) => row.ownerId },
   *   (cap) => db.notes.where({ ownerId: cap.sub }))
   *
   * fn receives (cap, args, { vault }). cap.sub is the user of this call. With createIsolation({ vault }), vault is
   * scoped to cap.sub: it opens only that user's values, so a query returning someone else's row cannot leak it.
   * Every op must declare:
   *   access: 'read' | 'write'  GET routes may only be granted read ops (a payload running in a read route
   *                             has no write channel to smuggle data out through).
   *   owner(row) or shared:true Moving authorization from handlers into the broker does not make it disappear;
   *                             a buggy broker query is still an IDOR. With `owner`, the broker checks every
   *                             returned row and refuses to return rows that belong to someone else.
   *                             `shared: true` states explicitly that the op returns data visible to everyone.
   */
  define(name, options, fn) {
    if (!OP_NAME.test(name)) throw new Error(`[lootless] invalid broker op name: ${name}`);
    if (this.#ops.has(name)) throw new Error(`[lootless] broker op already defined: ${name}`);
    if (typeof fn !== 'function') throw new TypeError('[lootless] broker op handler must be a function');
    if (!options || typeof options !== 'object') throw new TypeError(`[lootless] broker op ${name}: options are required`);
    for (const k of Object.keys(options)) {
      if (!DEFINE_KEYS.has(k)) throw new Error(`[lootless] broker op ${name}: unknown option "${k}"`);
    }
    if (options.access !== 'read' && options.access !== 'write') {
      throw new TypeError(`[lootless] broker op ${name}: access must be 'read' or 'write'`);
    }
    const hasOwner = typeof options.owner === 'function';
    if (options.owner !== undefined && !hasOwner) throw new TypeError(`[lootless] broker op ${name}: owner must be a function (row) => ownerId`);
    if (options.shared !== undefined && options.shared !== true) throw new TypeError(`[lootless] broker op ${name}: shared can only be true`);
    if (hasOwner === (options.shared === true)) {
      throw new Error(`[lootless] broker op ${name}: declare exactly one of owner: (row) => ownerId, or shared: true`);
    }
    this.#ops.set(name, { args: toSchema(options.args ?? {}), fn, access: options.access, owner: options.owner ?? null });
    return this;
  }

  has(name) {
    return this.#ops.has(name);
  }

  /**
   * Define list / get / create / update / delete ops for a table, scoped to the capability's user by construction.
   *   broker.resource('notes', { db: dbAdapters.sqlite(db), owner: 'owner_id', columns: { title: s.string({ max: 200 }) } })
   * Returns the op names. See resource.js.
   */
  resource(name, options) {
    const { ops, id } = defineResource(this, name, options);
    for (const op of ops) Object.assign(this.#ops.get(op), { resource: name, resourceId: id });
    return ops;
  }

  get hasVault() {
    return this.#vault !== null;
  }

  /** { access, scope: 'owner' | 'shared', resource? } for permission reports; undefined for unknown ops */
  describe(name) {
    const d = this.#ops.get(name);
    if (!d) return undefined;
    return { access: d.access, scope: d.owner ? 'owner' : 'shared', ...(d.resource ? { resource: d.resource, id: d.resourceId } : {}) };
  }

  /** Every defined op name */
  names() {
    return [...this.#ops.keys()];
  }

  /** 'read' | 'write' | undefined (unknown op) */
  accessOf(name) {
    return this.#ops.get(name)?.access;
  }

  /**
   * expectSid: the session assigned to the sandbox that sent this call. Rejected if it differs from the token's sid
   * (so a token from another session is useless even if obtained by any means).
   */
  async call(token, op, rawArgs, { expectSid } = {}) {
    const def = typeof op === 'string' ? this.#ops.get(op) : undefined;
    if (!def) throw this.#deny('unknown_op', { op: String(op).slice(0, 64) }, expectSid);
    let cap;
    try {
      cap = this.#verifier.verify(token, { aud: this.#audience, op });
    } catch (e) {
      throw this.#deny(e instanceof CapabilityError ? e.reason : 'invalid', { op }, expectSid);
    }
    if (expectSid !== undefined && cap.sid !== expectSid) throw this.#deny('session_mismatch', { op, sub: cap.sub }, expectSid);
    const args = validate(def.args, rawArgs ?? {});
    const vault = this.#vault;
    let scoped;
    // created on first use, so ops that do not use the vault never depend on it
    const ctx = Object.freeze({ get vault() { return vault ? (scoped ??= vault.for(cap.sub)) : null; } });
    const result = await def.fn(cap, args, ctx);
    if (def.owner) this.#checkOwnership(op, def.owner, cap, result);
    return result;
  }

  /** Safety net for IDOR bugs in broker functions: every returned row must belong to cap.sub. */
  #checkOwnership(op, owner, cap, result) {
    if (result === null || result === undefined || typeof result !== 'object') return;
    const rows = Array.isArray(result) ? result : [result];
    for (const row of rows) {
      let id;
      try {
        id = owner(row);
      } catch {
        id = undefined;
      }
      if (id === undefined || id === null || String(id) !== cap.sub) {
        this.#onEvent({ type: 'broker_cross_user_result', op, sub: cap.sub });
        throw new BrokerError('cross_user_result', 500);
      }
    }
  }

  #deny(reason, detail, session) {
    if (session === undefined) this.#onEvent({ type: 'broker_denied', reason, ...detail });
    else {
      const now = Date.now();
      let d = this.#denials.get(session);
      const before = d && now - d.at >= MINUTE ? d.n - DENIALS : 0;
      if (!d || now - d.at >= MINUTE) {
        this.#denials.delete(session);
        this.#denials.set(session, (d = { at: now, n: 0 }));
        if (this.#denials.size > MAX_SESSIONS) this.#denials.delete(this.#denials.keys().next().value);
      }
      if (++d.n <= DENIALS) {
        const more = before > 0 ? { suppressed: before } : d.n === DENIALS ? { more: 'not reported for a minute' } : {};
        this.#onEvent({ type: 'broker_denied', reason, ...detail, ...more });
      }
    }
    return new BrokerError(reason);
  }
}
