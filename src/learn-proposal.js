// lootless-start --learn: what the app used (src/learn.js) as a proposed lootless.policy.json. Nothing in it is applied:
// a person reads it, writes each reason, and copies what the app needs into lootless.policy.json.
//
// Every entry has the reason "TODO ...", which the policy refuses until it is replaced, and evidence: where each use
// came from, and whether it happened while a request was handled (then a request may have chosen it: a path or a
// destination taken from input belongs in no policy).
import { leaves } from './paths.js';
import { readdirSync, statSync } from 'node:fs';
import path from 'node:path';
import { packageFromPath } from './hints.js';

const TODO = 'TODO: why the app needs this';
const TODO_REQUEST = 'TODO: why the app needs this (seen once the app was taking connections: make sure no request chooses it)';
// files at the project root that are its code or its configuration: never proposed as writable
const ROOT_FILES = new Set(['package.json', 'package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lockb', 'lootless.policy.json', 'lootless.policy.proposed.json', 'lootless.policy.proposed.previous.json', 'lootless.codegen.lock', 'lootless.codegen.sources', 'node_modules', '']);
const CODE_FILE = /\.(c|m)?(j|t)sx?$|\.node$|\.wasm$/i;

/** A module of the app, or a package, in a folder (four levels down, 5000 folders at most), or null. */
function codeIn(dir) {
  const queue = [[dir, 0]];
  for (let seen = 0; queue.length && seen < 5000; seen++) {
    const [d, depth] = queue.shift();
    let entries;
    try {
      entries = readdirSync(d, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const e of entries) {
      if (e.isFile() && (CODE_FILE.test(e.name) || e.name === 'package.json')) return path.join(d, e.name);
      if (e.isDirectory() && depth < 4) queue.push([path.join(d, e.name), depth + 1]);
    }
  }
  return null;
}
const MAX_EVIDENCE = 5;
const LOOPBACK = /^(localhost|127\.\d+\.\d+\.\d+|\[?::1\]?)(:|$)/i;

const inside = (p, d) => {
  const rel = path.relative(d, p);
  return rel === '' || !leaves(rel);
};
const where = (from) => (from.package ? `package ${from.package}` : `${from.file}${from.line ? `:${from.line}` : ''}`);

/**
 * The proposal from the learned uses ([{ kind, value, from, request }]): { proposal, notes }. proposal is the file's
 * content: { policy, evidence }; notes are lines for the terminal. policy, when given, is the current one (as loaded):
 * what it allows already is left out.
 */
export function propose(uses, { root, policy = null }) {
  const evidence = new Map(); // "section value" → { request, from: Set }
  const add = (section, value, use) => {
    const k = `${section} ${value}`;
    const e = evidence.get(k) ?? { section, value, request: false, from: new Set() };
    e.request ||= use.request;
    if (e.from.size < MAX_EVIDENCE) e.from.add(`${where(use.from)}${use.request ? ' (during a request)' : ''}`);
    evidence.set(k, e);
  };
  const notes = [];
  const has = (list, test) => (list ?? []).some(test);

  for (const use of uses) {
    switch (use.kind) {
      case 'write':
      case 'writeDir': {
        // a folder made is written itself (for the project: its top folder, as for a file in it); a file, its folder
        const abs = use.kind === 'writeDir' ? path.join(use.value, '_') : use.value;
        let target;
        if (inside(abs, root)) {
          const parts = path.relative(root, abs).split(path.sep);
          // a folder of the project (./data), or a file at its root (./app.log)
          target = `./${parts[0]}`;
          if (use.kind === 'writeDir' && parts.length === 1) parts[0] = ''; // the project root itself
          if (ROOT_FILES.has(parts[0])) {
            notes.push(`a write to ${parts[0] || 'the project root'} (${abs}, from ${where(use.from)}): a policy cannot allow it (code and configuration the app can write is what an attacker plants)`);
            continue;
          }
          let isDir = parts.length > 1;
          try {
            isDir ||= statSync(path.join(root, parts[0])).isDirectory();
          } catch {}
          const code = isDir ? codeIn(path.join(root, parts[0])) : CODE_FILE.test(parts[0]) ? path.join(root, parts[0]) : null;
          if (code) {
            notes.push(`a write to ${target} (from ${where(use.from)}), which holds the app's code (${code}): give the app a folder of its own for what it writes, such as ./data`);
            continue;
          }
        } else target = path.dirname(abs);
        if (policy && has(policy.write, (w) => inside(path.resolve(root, target), w.path))) continue;
        add('write', target, use);
        break;
      }
      case 'read': {
        if (policy && has(policy.read, (r) => inside(use.value, r.path)) || has(policy?.write, (w) => inside(use.value, w.path))) continue;
        add('read', use.value, use);
        break;
      }
      case 'addon': {
        const pkg = packageFromPath(use.value);
        if (!pkg) {
          notes.push(`a native addon outside node_modules (${use.value}, from ${where(use.from)}): install it as a package to allow it`);
          continue;
        }
        if (policy && has(policy.addons, (a) => a.package === pkg)) continue;
        add('addons', pkg, use);
        break;
      }
      case 'codeGeneration': {
        if (!use.from.package) {
          notes.push(`the app's own code turns strings into code (${use.value} at ${where(use.from)}): no policy entry allows that; compile it ahead of time or at startup`);
          continue;
        }
        if (policy && (policy.codeGenerationEverywhere || has(policy.codeGeneration, (c) => c.package === use.from.package))) continue;
        add('codeGeneration', use.from.package, use);
        break;
      }
      case 'childProcess':
      case 'worker':
      case 'proto':
      case 'sqlite':
        if (policy?.[use.kind]) continue;
        add(use.kind, '', use);
        break;
      case 'ffi':
        notes.push(`node:ffi opened ${use.value || 'the program itself'} (${where(use.from)}): lootless-start switches node:ffi off and no policy entry allows it; use a native addon, installed as a package`);
        continue;
      case 'egress': {
        const dest = String(use.value).replace(/ \(udp\)$/, '');
        if (LOOPBACK.test(dest)) continue; // the app's own machine: allow it by name or address if the list needs it
        if (policy?.egress && has(policy.egress, (e) => e.to === dest)) continue;
        add('egress', dest, use);
        break;
      }
      default:
    }
  }

  // a folder of the project the app may write, it may read: a read below one needs no entry of its own. Not outside
  // the project: a write to the temp folder or the home folder must not hide a read of ~/.ssh or an .env there
  const writeTargets = [...evidence.values()].filter((e) => e.section === 'write' && e.value.startsWith('./')).map((e) => path.resolve(root, e.value));
  for (const [k, e] of evidence) if (e.section === 'read' && writeTargets.some((w) => inside(e.value, w))) evidence.delete(k);
  const allow = {};
  const evidenceOut = {};
  const reason = (e) => (e.request ? TODO_REQUEST : TODO);
  const sorted = [...evidence.values()].sort((a, b) => (a.section === b.section ? a.value.localeCompare(b.value) : a.section.localeCompare(b.section)));
  for (const e of sorted) {
    const at = `allow.${e.section}${e.value ? ` ${e.value}` : ''}`;
    evidenceOut[at] = [...e.from];
    switch (e.section) {
      case 'write':
      case 'read': {
        // a project path as written (./data); outside it, the absolute path
        (allow[e.section] ??= []).push({ path: e.value, reason: reason(e) });
        break;
      }
      case 'addons':
      case 'codeGeneration':
        (allow[e.section] ??= []).push({ package: e.value, reason: reason(e) });
        break;
      case 'egress':
        (allow.egress ??= []).push({ to: e.value, reason: reason(e) });
        break;
      default:
        allow[e.section] = { reason: reason(e) };
    }
  }
  if (allow.codeGeneration) notes.push('allow.codeGeneration: then record what those packages generate: npx lootless-start --codegen record app.js (with your tests), and review lootless.codegen.sources/');
  return { proposal: { policy: { version: 1, allow }, evidence: evidenceOut }, notes, count: sorted.length };
}
