// Test helpers for broker ops: call them as a given user, and check that one user cannot reach another's data.
//
//   import { asUser, checkCrossUser } from 'lootless/testing';
//   const alice = asUser(iso, 'alice');
//   await alice.call('notes.create', { title: 'hi' });
//
//   const report = await checkCrossUser(iso, { resource: 'notes', sample: { title: 'private', text: 'diary' } });
//   assert.deepEqual(report.problems, []);
import { randomUUID } from 'node:crypto';
import { ValidationError } from './validate.js';
import { BrokerError } from './isolation/broker.js';

/** Call broker ops as `sub`, with a capability for just that op, as a sandbox of that user would. */
export function asUser(iso, sub, { session = sub } = {}) {
  const id = String(sub);
  session = String(session); // the token carries it as a string
  return Object.freeze({
    sub: id,
    call: (op, args = {}) => iso.broker.call(iso.issuer.issue({ sub: id, sid: session, ops: [op], aud: 'data-broker' }), op, args, { expectSid: session }),
  });
}

const settle = (p) => p.then((value) => ({ value }), (error) => ({ error }));
// search the JSON text for each marker as JSON would write it (quotes and backslashes escaped)
const leaks = (value, markers) => {
  const text = JSON.stringify(value ?? null);
  return markers.some((m) => text.includes(JSON.stringify(m).slice(1, -1)));
};
// An attempt the broker refused before running the op proves nothing about the op.
const notRun = (e) => e instanceof ValidationError || (e instanceof BrokerError && e.reason !== 'cross_user_result');

/**
 * Seed data as one user, then try to reach it as another. Two forms:
 *
 * - A resource (broker.resource):
 *     checkCrossUser(iso, { resource: 'notes', sample: { title: '...' }, change: { title: '...' } })
 *   `sample` is a valid create payload; `change` a valid update payload (default: sample with its strings altered).
 *   The other user tries get, list, update, and delete; the owner's row must come back unchanged.
 * - Any ops:
 *     checkCrossUser(iso, { seed: async (owner, marker) => seeded, attempts: [{ op, args }], verify: async (owner, seeded) => true })
 *   `seed` stores data containing `marker` as `owner`; each attempt runs as the other user with args built from
 *   what seed returned; a result containing the marker is a leak. Pass `verify` to check that the owner's data is
 *   intact afterwards (return true, or a description of what changed); without it only reads are checked.
 *
 * Returns { ok, problems }. Also reported: a broker owner check that fired (cross_user_result: nothing leaked, but
 * the query is wrong), and attempts the broker refused before the op ran (unknown op, invalid args), which test
 * nothing.
 */
export async function checkCrossUser(iso, { resource, sample, change, seed, attempts, verify, users = ['lootless-owner', 'lootless-other'] } = {}) {
  const [owner, other] = users.map((u) => asUser(iso, u));
  const problems = [];
  const record = (what, r, markers) => {
    if (r.error?.reason === 'cross_user_result') problems.push(`${what}: returned another user's rows (stopped by the owner check; fix the query)`);
    else if (r.error && notRun(r.error)) problems.push(`${what}: not tested, the broker refused the attempt before the op ran (${r.error.reason ?? r.error.message}${r.error instanceof ValidationError ? ': pass valid args' : ''})`);
    else if (r.error === undefined && leaks(r.value, markers)) problems.push(`${what}: returned the other user's data`);
  };

  if (resource !== undefined) {
    if (!sample || typeof sample !== 'object') throw new TypeError('[lootless] checkCrossUser: a resource check needs `sample`, a valid create payload');
    const describe = (op) => iso.broker.describe(`${resource}.${op}`);
    if (!describe('create')) throw new Error(`[lootless] checkCrossUser: resource ${resource} has no create op to seed data with`);
    const markers = Object.values(sample).filter((v) => typeof v === 'string' && v.trim().length >= 3).map((v) => v.trim());
    if (markers.length === 0) throw new TypeError('[lootless] checkCrossUser: sample needs at least one string value of 3+ characters to look for');
    const created = await owner.call(`${resource}.create`, sample);
    const id = created[describe('create').id];
    const before = JSON.stringify(created);
    const readBack = async () => {
      if (describe('get')) return settle(owner.call(`${resource}.get`, { id }));
      if (describe('list')) {
        const r = await settle(owner.call(`${resource}.list`, {}));
        return r.error ? r : { value: r.value.find((row) => JSON.stringify(row).includes(JSON.stringify(id))) ?? null };
      }
      return null;
    };
    if (describe('get')) record(`${resource}.get`, await settle(other.call(`${resource}.get`, { id })), markers);
    if (describe('list')) record(`${resource}.list`, await settle(other.call(`${resource}.list`, {})), markers);
    if (describe('update')) {
      const scribble = change ?? Object.fromEntries(Object.entries(sample).map(([k, v]) => [k, typeof v === 'string' ? `${v.trim()}-changed` : v]));
      const r = await settle(other.call(`${resource}.update`, { id, ...scribble }));
      if (r.error && notRun(r.error) && change === undefined) problems.push(`${resource}.update: not tested, the altered sample is not a valid update (${r.error.reason ?? r.error.message}); pass change: { ... }`);
      else record(`${resource}.update`, r, markers);
    }
    if (describe('delete')) {
      const r = await settle(other.call(`${resource}.delete`, { id }));
      if (r.value?.deleted === true) problems.push(`${resource}.delete: deleted the other user's row`);
      else record(`${resource}.delete`, r, []);
    }
    if (describe('update') || describe('delete')) {
      const after = await readBack();
      if (after === null) problems.push(`${resource}: changes not verified (the resource has neither get nor list)`);
      else if (after.error || after.value === null) problems.push(`${resource}: the owner's row is gone or unreadable after the other user's attempts`);
      else if (JSON.stringify(after.value) !== before) problems.push(`${resource}: the owner's row was changed by the other user`);
    }
    return { ok: problems.length === 0, problems };
  }

  if (typeof seed !== 'function' || !Array.isArray(attempts)) throw new TypeError('[lootless] checkCrossUser: pass { resource, sample } or { seed, attempts }');
  if (verify !== undefined && typeof verify !== 'function') throw new TypeError('[lootless] checkCrossUser: verify must be a function');
  const marker = `lootless-marker-${randomUUID()}`;
  const seeded = await seed(owner, marker);
  for (const a of attempts) {
    const args = typeof a.args === 'function' ? a.args(seeded) : a.args ?? {};
    record(a.op, await settle(other.call(a.op, args)), [marker]);
  }
  if (verify) {
    const intact = await verify(owner, seeded);
    if (intact !== true) problems.push(`the owner's data changed after the other user's attempts${typeof intact === 'string' ? `: ${intact}` : ''}`);
  }
  return { ok: problems.length === 0, problems };
}
