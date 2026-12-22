// What a change to lootless.policy.json and lootless.codegen.lock allows that was not allowed before, in words a reviewer
// reads in a pull request (lootless-check --since <ref>). Widening is not wrong (an app may need a new folder or a new
// template engine), but it is the part of a change that needs a reviewer's eye, so it is listed first and by itself.
//
// Compares the files as written (not as loaded): a policy at an old commit may name paths that no longer exist.

/** Each list of the policy, the field that names an entry, and how a widening reads. */
const LISTS = [
  { at: ['allow', 'write'], key: (e) => e?.path, says: (k) => `may write to ${k}` },
  { at: ['allow', 'read'], key: (e) => e?.path, says: (k) => `may read ${k} (outside the project)` },
  { at: ['allow', 'addons'], key: (e) => e?.package, says: (k) => `${k} may load a native addon` },
  { at: ['allow', 'codeGeneration'], key: (e) => e?.package, says: (k) => `${k} may turn recorded strings into code` },
  { at: ['allow', 'vm'], key: (e) => e?.package, says: (k) => `${k} may compile any string with vm, recorded or not` },
  { at: ['check', 'ignore'], key: (e) => (e?.rule === undefined ? undefined : `${e.rule} in ${e.path}`), says: (k) => `lootless-check no longer reports ${k}` },
];

/** Switches: present means on. */
const SWITCHES = [
  { at: ['allow', 'codeGenerationEverywhere'], says: 'every package may turn any string into code (V8\'s refusal is off for the whole process)' },
  { at: ['allow', 'childProcess'], says: 'the app may start processes' },
  { at: ['allow', 'worker'], says: 'the app may start worker threads' },
  { at: ['allow', 'sqlite'], says: 'the app may use node:sqlite, which reads and writes any file the user may (the permission model does not reach it)' },
  { at: ['allow', 'proto'], says: '__proto__ is no longer refused' },
  { at: ['allow', 'egressMetadata'], says: 'the app may connect to cloud metadata addresses (they hand out the instance\'s credentials)' },
];

// allow.egress is a list the other way round: without it, the app may connect anywhere but cloud metadata
const EGRESS = { at: ['allow', 'egress'], key: (e) => e?.to, says: (k) => `may connect to ${k}` };

// Sections with a mode and exceptions: off, report (also without the section), enforce
const STRENGTH = new Map([['off', 0], ['report', 1], ['enforce', 2]]);
const MODED = [
  {
    section: 'gate',
    says: ['requests are not checked before the app sees them (gate off)', 'requests the gate would refuse are only reported (gate report)', 'requests with two readings are refused before the app sees them (gate enforce)'],
    key: (e) => (e?.header === undefined ? `rule ${e?.rule}` : `header ${e.header}`),
    passes: (k) => `the request gate lets through: ${k}`,
  },
  {
    section: 'nodeAdvisories',
    says: ['known vulnerabilities of the running Node are not mentioned (nodeAdvisories off)', 'the app starts on a Node with known vulnerabilities, which are reported (nodeAdvisories report)', 'the app does not start on a Node with known vulnerabilities (nodeAdvisories enforce)'],
    key: (e) => e?.cve,
    passes: (k) => `a Node with ${k} is accepted`,
  },
];

const get = (o, at) => at.reduce((v, k) => (v && typeof v === 'object' ? v[k] : undefined), o);
const reasonOf = (e) => (e && typeof e === 'object' && typeof e.reason === 'string' ? e.reason : '');
const keyed = (list, key) => {
  const m = new Map();
  if (Array.isArray(list)) for (const e of list) m.set(String(key(e) ?? JSON.stringify(e)), e);
  return m;
};

/**
 * Changes between two policies (parsed JSON, or null for no file): { widened, narrowed, changed }, each a list of
 * { section, says, reason }. `changed` holds entries whose reason alone changed.
 */
export function policyChanges(before, after) {
  const widened = [];
  const narrowed = [];
  const changed = [];
  for (const { at, key, says } of LISTS) {
    const section = at.join('.');
    const a = keyed(get(before, at), key);
    const b = keyed(get(after, at), key);
    for (const [k, e] of b) {
      if (!a.has(k)) widened.push({ section, says: says(k), reason: reasonOf(e) });
      else if (reasonOf(a.get(k)) !== reasonOf(e)) changed.push({ section, says: says(k), reason: reasonOf(e), was: reasonOf(a.get(k)) });
    }
    for (const [k, e] of a) if (!b.has(k)) narrowed.push({ section, says: says(k), reason: reasonOf(e) });
  }
  {
    const section = EGRESS.at.join('.');
    const a = get(before, EGRESS.at);
    const b = get(after, EGRESS.at);
    if (a === undefined && b !== undefined) narrowed.push({ section, says: 'the app may connect only to the destinations in allow.egress (it could connect anywhere but cloud metadata)', reason: '' });
    else if (a !== undefined && b === undefined) widened.push({ section, says: 'the app may connect anywhere but cloud metadata (allow.egress removed, which listed the only destinations)', reason: '' });
    else if (a !== undefined) {
      const ka = keyed(a, EGRESS.key);
      const kb = keyed(b, EGRESS.key);
      for (const [k, e] of kb) {
        if (!ka.has(k)) widened.push({ section, says: EGRESS.says(k), reason: reasonOf(e) });
        else if (reasonOf(ka.get(k)) !== reasonOf(e)) changed.push({ section, says: EGRESS.says(k), reason: reasonOf(e), was: reasonOf(ka.get(k)) });
      }
      for (const [k, e] of ka) if (!kb.has(k)) narrowed.push({ section, says: EGRESS.says(k), reason: reasonOf(e) });
    }
  }
  for (const { at, says } of SWITCHES) {
    const section = at.join('.');
    const a = get(before, at);
    const b = get(after, at);
    if (a === undefined && b !== undefined) widened.push({ section, says, reason: reasonOf(b) });
    else if (a !== undefined && b === undefined) narrowed.push({ section, says, reason: reasonOf(a) });
    else if (a !== undefined && reasonOf(a) !== reasonOf(b)) changed.push({ section, says, reason: reasonOf(b), was: reasonOf(a) });
  }
  // gate and nodeAdvisories: without them, report. Less than before is widening
  for (const { section, says, key, passes } of MODED) {
    const strength = (p) => STRENGTH.get(p?.[section]?.mode ?? 'report') ?? -1;
    const a = strength(before);
    const b = strength(after);
    if (a !== b) (b < a ? widened : narrowed).push({ section: `${section}.mode`, says: says[b] ?? `${section}.mode is not one this version of lootless-check reads: review it by hand`, reason: reasonOf(after?.[section]) });
    const ka = keyed(before?.[section]?.except, key);
    const kb = keyed(after?.[section]?.except, key);
    for (const [k, e] of kb) {
      if (!ka.has(k)) widened.push({ section: `${section}.except`, says: passes(k), reason: reasonOf(e) });
      else if (reasonOf(ka.get(k)) !== reasonOf(e)) changed.push({ section: `${section}.except`, says: passes(k), reason: reasonOf(e), was: reasonOf(ka.get(k)) });
    }
    for (const [k, e] of ka) if (!kb.has(k)) narrowed.push({ section: `${section}.except`, says: passes(k), reason: reasonOf(e) });
  }
  // the file itself removed: with no policy, exceptions in code (createApp's egress) and lootless-start's --allow-*
  // options are accepted again, which nothing in the file shows
  if (before !== null && before !== undefined && (after === null || after === undefined)) widened.push({ section: 'lootless.policy.json', says: 'the policy file is removed: exceptions in code and lootless-start --allow-* options are accepted again', reason: '' });
  // a section this version does not know (a newer policy): shown, so that nothing widens unseen
  for (const top of ['allow', 'check']) {
    const known = new Set([...LISTS, ...SWITCHES, EGRESS].filter((x) => x.at[0] === top).map((x) => x.at[1]));
    const names = new Set([...Object.keys(get(before, [top]) ?? {}), ...Object.keys(get(after, [top]) ?? {})]);
    for (const name of names) {
      if (known.has(name)) continue;
      const a = JSON.stringify(get(before, [top, name]));
      const b = JSON.stringify(get(after, [top, name]));
      if (a !== b) widened.push({ section: `${top}.${name}`, says: `${top}.${name} changed (not a section this version of lootless-check reads): review it by hand`, reason: '' });
    }
  }
  return { widened, narrowed, changed };
}

/**
 * Changes between two locks (Map hash → package, or null): sources added and removed, counted by package. With
 * sourceOf(hash) → 'ok' | 'missing' | 'mismatch' (lootless.codegen.sources/<hash>.txt), each added package lists the
 * files a reviewer reads, and the hashes that have none that matches.
 */
export function lockChanges(before, after, sourceOf = null) {
  const count = (from, without) => {
    const by = new Map();
    for (const [h, pkg] of from ?? []) {
      if (without?.has(h)) continue;
      const entry = by.get(pkg) ?? { package: pkg, sources: 0, files: [], unreadable: [] };
      entry.sources++;
      if (sourceOf) {
        const state = sourceOf(h, pkg);
        if (state === 'ok') entry.files.push(`lootless.codegen.sources/${h}.txt`);
        else entry.unreadable.push({ hash: h, state });
      }
      by.set(pkg, entry);
    }
    return [...by.values()].sort((a, b) => a.package.localeCompare(b.package)).map((e) => (sourceOf ? { ...e, files: e.files.sort() } : { package: e.package, sources: e.sources }));
  };
  return { added: count(after, before), removed: count(before, after).map(({ package: p, sources }) => ({ package: p, sources })) };
}

const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

/** The changes as lines of text; markdown for a pull request's summary when asked. */
/**
 * Text from the change under review, as a terminal or a page can show it: a control character could erase the line that
 * says what the change allows, and an invisible or direction-changing one could make it read as something else.
 */
export const visible = (text) => String(text).replace(/[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g, (c) => `\\u{${c.charCodeAt(0).toString(16)}}`);

export function describeChanges({ policy, lock }, { markdown = false, ref = 'the base' } = {}) {
  const out = [];
  // names, paths, and reasons come from the files under review: in markdown each item is a code span, which renders
  // no link (not even a bare URL), image, or HTML; a backtick in it becomes ', and line breaks become spaces
  const flat = (t) => visible(t.replace(/[\r\n]+/g, ' '));
  const item = (t) => out.push(markdown ? `- \`${flat(t).replaceAll('`', "'")}\`` : `  ${flat(t)}`);
  const reason = (r) => (r ? ` (reason: ${r})` : '');
  const head = (s) => out.push(markdown ? `\n**${s}**` : s);
  const widenedCount = policy.widened.length + lock.added.length;
  out.push(markdown ? `### Lootless policy since ${ref}` : `[lootless-check] policy and lock since ${ref}:`);
  if (!widenedCount && !policy.narrowed.length && !policy.changed.length && !lock.removed.length) {
    item('no change');
    return out.join('\n');
  }
  if (policy.widened.length) {
    head('Widened: review these');
    for (const w of policy.widened) item(`${w.says}${reason(w.reason)}  [${w.section}]`);
  }
  if (lock.added.length) {
    head('New recorded code (lootless.codegen.lock): review like code');
    const MAX_FILES = 50;
    let listed = 0;
    for (const a of lock.added) {
      item(`${a.package}: ${plural(a.sources, 'new source')}`);
      for (const f of a.files ?? []) if (listed++ < MAX_FILES) item(`  read ${f}`);
      // a hash with no source to read, or one whose source does not hash to it: the lock says nothing a reviewer can check
      if (a.unreadable?.length) item(`  ${plural(a.unreadable.length, 'source')} with no readable text (lootless.codegen.sources/ missing or not matching): record again with --codegen record, or refuse the change`);
    }
    if (listed > MAX_FILES) item(`  and ${listed - MAX_FILES} more files in lootless.codegen.sources/`);
  }
  if (policy.changed.length) {
    head('Reason changed');
    for (const c of policy.changed) item(`${c.says}: "${c.was}" → "${c.reason}"  [${c.section}]`);
  }
  if (policy.narrowed.length || lock.removed.length) {
    head('Narrowed');
    for (const n of policy.narrowed) item(`no longer: ${n.says}  [${n.section}]`);
    for (const r of lock.removed) item(`${r.package}: ${plural(r.sources, 'source')} removed from the lock`);
  }
  return out.join('\n');
}
