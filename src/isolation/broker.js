// Data broker: 샌드박스가 데이터에 닿는 유일한 통로.
// 샌드박스는 SQL도, DB 접속 정보도 갖지 않는다. 미리 선언된 좁은 함수만 호출할 수 있고,
// 범위(누구의 데이터인가)는 샌드박스가 주장하는 값이 아니라 서명된 capability의 sub로 정해진다.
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
   * fn은 (cap, args)를 받는다. cap.sub가 이 호출의 사용자다.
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
   * expectSid: 이 호출을 보낸 샌드박스에 배정된 세션. 토큰의 sid와 다르면 거부한다
   * (다른 세션의 토큰을 어떤 경로로든 손에 넣어도 쓸 수 없게).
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
