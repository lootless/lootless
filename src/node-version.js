// The running Node against the known vulnerabilities of its release line (src/node-advisories.json, written from the
// Node project's own lists by scripts/update-node-advisories.js and reviewed with each release of Lootless).
//
// Lootless runs on Node's HTTP parser, TLS, JSON.parse, and permission model, and cannot make up for a hole in them: only
// another Node can. lootless-start says so before the app starts, and a production app when it listens (hostChecks).
// "nodeAdvisories": { "mode": "enforce" } in lootless.policy.json makes lootless-start refuse instead. The list is the
// one this version of Lootless came with: it knows nothing later, and nothing starts to be refused without an update.
import { readFileSync } from 'node:fs';
import { withHint, SEE, FIX_LINE } from './hints.js';

/** The lines whose APIs were reviewed for strict lockdown and the cell tier (test/fixtures/cell-surface, a file per line). */
export const REVIEWED_NODE = [22, 24, 26];
export const ADVISORY_MODES = ['report', 'enforce', 'off'];
const SEVERITIES = ['critical', 'high', 'medium', 'low'];
const SHOWN = 3;

let data;
const advisories = () => (data ??= JSON.parse(readFileSync(new URL('./node-advisories.json', import.meta.url), 'utf8')));

const parts = (v) => v.split('.').map(Number);
const older = (a, b) => {
  for (let i = 0; i < 3; i++) if (a[i] !== b[i]) return a[i] < b[i];
  return false;
};

/**
 * What is known about a Node version: { known, use, ended }. known: its vulnerabilities (not those in except, a list of
 * CVE ids), worst first; use: the first version of the line with all of them fixed; ended: the day its line's support
 * ended, once past.
 */
export function checkNode({ version = process.versions.node, platform = process.platform, now = Date.now(), except = [] } = {}) {
  const { lines, vulnerabilities } = advisories();
  const m = /^(\d+)\.(\d+)\.(\d+)(-?)/.exec(version);
  const line = m && lines[m[1]];
  if (!line) return { known: [], use: null, ended: null };
  const at = [Number(m[1]), Number(m[2]), Number(m[3])];
  // a pre-release (24.1.0-rc.1) comes before the release of its number
  const without = (fixed) => older(at, parts(fixed)) || (m[4] === '-' && !older(parts(fixed), at));
  const known = vulnerabilities.filter((v) => v.fixed[m[1]] && without(v.fixed[m[1]]) && (!v.platforms || v.platforms.includes(platform)) && !except.includes(v.cve));
  const use = known.map((v) => v.fixed[m[1]]).reduce((a, b) => (a && !older(parts(a), parts(b)) ? a : b), null);
  // supported through the end of that day
  return { known, use, ended: now >= Date.parse(line.end) + 86_400_000 ? line.end : null };
}

/** The findings of checkNode as messages: { vulnerable, ended }, each null when there is nothing to say. */
export function nodeMessages(options = {}) {
  const { version = process.versions.node, now = Date.now() } = options;
  const { reviewed, lines } = advisories();
  const { known, use, ended } = checkNode(options);
  const major = version.split('.')[0];
  let vulnerable = null;
  if (known.length) {
    const counts = SEVERITIES.map((s) => [known.filter((v) => v.severity === s).length, s]).filter(([n]) => n).map(([n, s]) => `${n} ${s}`);
    const model = known.filter((v) => v.permission).length;
    const worst = known.slice(0, SHOWN).map((v) => `${FIX_LINE}${v.cve} (${v.severity}) ${v.title}`).join('');
    vulnerable = withHint(
      `Node ${version} has ${known.length} known vulnerabilit${known.length === 1 ? 'y' : 'ies'} fixed in later releases: ${counts.join(', ')}${model ? `; ${model} in the permission model, which lootless-start relies on` : ''}${worst}${known.length > SHOWN ? `${FIX_LINE}and ${known.length - SHOWN} more` : ''}`,
      `use Node ${use} or later (list of ${reviewed})`,
      SEE.node,
    );
  }
  const supported = Object.keys(lines).filter((l) => now < Date.parse(lines[l].end) + 86_400_000);
  return {
    vulnerable,
    ended: ended && withHint(`Node ${major} is out of support since ${ended}: vulnerabilities found since then are not fixed in it, and not listed for it`, supported.length ? `use a supported line (${supported.join(', ')})` : 'use a supported line', SEE.node),
  };
}
