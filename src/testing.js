// Test helpers for broker ops: call them as a given user, and check that one user cannot reach another's data.
//
//   import { asUser, checkCrossUser } from 'lootless/testing';
//   const alice = asUser(iso, 'alice');
//   await alice.call('notes.create', { title: 'hi' });
//
//   const report = await checkCrossUser(iso, { resource: 'notes', sample: { title: 'private', text: 'diary' } });
//   assert.deepEqual(report.problems, []);
import { randomUUID } from 'node:crypto';

/** Call broker ops as `sub`, with a capability for just that op, as a sandbox of that user would. */
export function asUser(iso, sub, { session = String(sub) } = {}) {
  const id = String(sub);
  return Object.freeze({
    sub: id,
    call: (op, args = {}) => iso.broker.call(iso.issuer.issue({ sub: id, sid: session, ops: [op], aud: 'data-broker' }), op, args, { expectSid: session }),
  });
}

const settle = (p) => p.then((value) => ({ value }), (error) => ({ error }));
const leaks = (value, markers) => {
  const text = JSON.stringify(value ?? null);
  return markers.some((m) => text.includes(m));
};

/**
 * Seed data as one user, then try to read, change, and delete it as another. Two forms:
 *
 * - A resource (broker.resource): checkCrossUser(iso, { resource: 'notes', sample: { title: '...', ... } })
 *   `sample` is a valid create payload. Every op the resource has is tried.
 * - Any ops: checkCrossUser(iso, { seed: async (owner, marker) => ({ id }), attempts: [{ op, args: (seeded) => ({...}) }] })
 *   `seed` stores data containing `marker` as `owner`; each attempt runs as the other user with args built from
 *   what seed returned. A result that contains the marker is a leak.
 *
 * Returns { ok, problems: [string] }. A broker owner check that fires (cross_user_result) is a problem too: the
 * data did not leak, but the query behind the op is wrong.
 */
export async function checkCrossUser(iso, { resource, sample, seed, attempts, users = ['lootless-owner', 'lootless-other'] } = {}) {
  const [owner, other] = users.map((u) => asUser(iso, u));
  const problems = [];
  const record = (what, r, markers) => {
    if (r.error?.reason === 'cross_user_result') problems.push(`${what}: returned another user's rows (stopped by the owner check; fix the query)`);
    else if (r.error === undefined && leaks(r.value, markers)) problems.push(`${what}: returned the other user's data`);
  };

  if (resource !== undefined) {
    if (!sample || typeof sample !== 'object') throw new TypeError('[lootless] checkCrossUser: a resource check needs `sample`, a valid create payload');
    const has = (op) => iso.broker.describe(`${resource}.${op}`) !== undefined;
    if (!has('create')) throw new Error(`[lootless] checkCrossUser: resource ${resource} has no create op to seed data with`);
    const markers = Object.values(sample).filter((v) => typeof v === 'string' && v.length >= 3);
    if (markers.length === 0) throw new TypeError('[lootless] checkCrossUser: sample needs at least one string value of 3+ characters to look for');
    const created = await owner.call(`${resource}.create`, sample);
    const id = created[iso.broker.describe(`${resource}.create`).id];
    const before = JSON.stringify(created);
    if (has('get')) record(`${resource}.get`, await settle(other.call(`${resource}.get`, { id })), markers);
    if (has('list')) record(`${resource}.list`, await settle(other.call(`${resource}.list`, {})), markers);
    if (has('update')) {
      const scribble = Object.fromEntries(Object.entries(sample).map(([k, v]) => [k, typeof v === 'string' ? `x${randomUUID().slice(0, 8)}` : v]));
      record(`${resource}.update`, await settle(other.call(`${resource}.update`, { id, ...scribble })), markers);
    }
    if (has('delete')) {
      const r = await settle(other.call(`${resource}.delete`, { id }));
      if (r.value?.deleted === true) problems.push(`${resource}.delete: deleted the other user's row`);
    }
    if (has('get')) {
      const after = await settle(owner.call(`${resource}.get`, { id }));
      if (after.error || after.value === null) problems.push(`${resource}: the owner's row is gone after the other user's attempts`);
      else if (JSON.stringify(after.value) !== before) problems.push(`${resource}: the owner's row was changed by the other user`);
    }
    return { ok: problems.length === 0, problems };
  }

  if (typeof seed !== 'function' || !Array.isArray(attempts)) throw new TypeError('[lootless] checkCrossUser: pass { resource, sample } or { seed, attempts }');
  const marker = `lootless-marker-${randomUUID()}`;
  const seeded = await seed(owner, marker);
  for (const a of attempts) {
    const args = typeof a.args === 'function' ? a.args(seeded) : a.args ?? {};
    record(a.op, await settle(other.call(a.op, args)), [marker]);
  }
  return { ok: problems.length === 0, problems };
}
