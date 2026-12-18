// Data broker: the only path through which a sandbox reaches data.
// The sandbox has neither SQL nor DB credentials. It can only call narrow, pre-declared functions,
// and scope (whose data) is set by the signed capability's sub, not by any value the sandbox claims.
import { toSchema, validate } from '../validate.js';
import { CapabilityError } from './capability.js';

const OP_NAME = /^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){0,3}$/;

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

  constructor({ verifier, audience = 'data-broker', onEvent = () => {} }) {
    this.#verifier = verifier;
    this.#audience = audience;
    this.#onEvent = onEvent;
  }

  /**
   * broker.define('notes.list', {}, (cap) => db.notes.filter((n) => n.owner === cap.sub))
   * fn receives (cap, args). cap.sub is the user of this call.
   */
  define(name, options, fn) {
    if (!OP_NAME.test(name)) throw new Error(`[lootless] invalid broker op name: ${name}`);
    if (this.#ops.has(name)) throw new Error(`[lootless] broker op already defined: ${name}`);
    if (typeof fn !== 'function') throw new TypeError('[lootless] broker op handler must be a function');
    this.#ops.set(name, { args: toSchema(options.args ?? {}), fn });
    return this;
  }

  has(name) {
    return this.#ops.has(name);
  }

  /**
   * expectSid: the session assigned to the sandbox that sent this call. Rejected if it differs from the token's sid
   * (so a token from another session is useless even if obtained by any means).
   */
  async call(token, op, rawArgs, { expectSid } = {}) {
    const def = typeof op === 'string' ? this.#ops.get(op) : undefined;
    if (!def) throw this.#deny('unknown_op', { op: String(op).slice(0, 64) });
    let cap;
    try {
      cap = this.#verifier.verify(token, { aud: this.#audience, op });
    } catch (e) {
      throw this.#deny(e instanceof CapabilityError ? e.reason : 'invalid', { op });
    }
    if (expectSid !== undefined && cap.sid !== expectSid) throw this.#deny('session_mismatch', { op, sub: cap.sub });
    const args = validate(def.args, rawArgs ?? {});
    return def.fn(cap, args);
  }

  #deny(reason, detail) {
    this.#onEvent({ type: 'broker_denied', reason, ...detail });
    return new BrokerError(reason);
  }
}
