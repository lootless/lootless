// What bin/lootless-doctor reports: whether this machine, this Node, and the project's Lootless files are what
// lootless-start and the app will need, found before the start instead of at it. It reads files; it runs none of the
// app's code, writes nothing, and opens a connection only when asked (connect, sandboxHost).
//
// A finding is { check, level, message }, as hostChecks gives them. Levels: 'fail' (lootless-start refuses, or a part
// of the app will not work), 'warn' (it runs with a hole or a stale entry), 'info' (a choice worth knowing), 'ok'.
import { existsSync, readdirSync, realpathSync, statSync } from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { findPolicy, loadPolicy, strayPolicy, inside, PolicyError } from './policy.js';
import { readText, notInProject, visible } from './project-file.js';
import { LOCK_FILE, SOURCES_DIR, readLock, sourceMatches } from './codegen-lock.js';
import { projectRoot, isTop } from './project.js';
import { nodeMessages, checkNode, REVIEWED_NODE } from './node-version.js';
import { hostChecks } from './hostcheck.js';
import { dropPermissionOptions, sqliteSwitch } from './node-flags.js';
import { parseEgressEntry } from './egress-entry.js';
import { install } from './egress-guard.js';
import { writeFrame, onFrames } from './isolation/frames.js';
import { withHint, SEE, FIX_LINE } from './hints.js';

const CONNECT_MS = 5_000;
const HOST_FRAME = 2 ** 16; // the answer to the probe is one short line
const MAX_SOURCE = 16 * 2 ** 20;
// names come from the project's files
const some = (names, max = 5) => `${names.slice(0, max).map(visible).join(', ')}${names.length > max ? `, and ${names.length - max} more` : ''}`;
const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

function nodeFindings(add, policy, { version, platform, now }) {
  const [major, minor] = version.split('.').map(Number);
  const mode = policy?.nodeAdvisories.mode ?? 'report';
  if (major < 22 || major === 23 || (major === 22 && minor < 19)) {
    add('fail', withHint(`Node ${version} is not one Lootless runs on`, 'use Node 22.19 or later of that line, or 24 or later', SEE.node));
  } else if (!REVIEWED_NODE.includes(major)) {
    add('warn', withHint(`Node ${major} was not reviewed for this version of Lootless (${REVIEWED_NODE.join(', ')} were): what it adds is not in the deny lists of strict lockdown and the cell tier`, 'use a reviewed line, or update Lootless', SEE.node));
  }
  if (mode === 'off') return add('info', withHint(`Node ${version}: known vulnerabilities are not looked at (nodeAdvisories.mode is "off")`, null, SEE.node));
  const options = { version, platform, now, except: policy?.nodeAdvisories.except };
  const { vulnerable, ended } = nodeMessages(options);
  if (ended) add('warn', ended);
  if (vulnerable) add(mode === 'enforce' ? 'fail' : 'warn', vulnerable);
  else add('ok', `Node ${version}: no known vulnerability${ended ? ' in the list, which ends with its support' : ''}`);
  const excepted = policy?.nodeAdvisories.except ?? [];
  if (excepted.length) {
    const reached = new Set(checkNode({ version, platform, now }).known.map((v) => v.cve));
    const stale = excepted.filter((c) => !reached.has(c));
    if (stale.length) add('info', `nodeAdvisories.except names ${some(stale)}, which this Node does not have: the ${stale.length === 1 ? 'entry' : 'entries'} can go`);
  }
}

const installed = (root, name) => existsSync(path.join(root, 'node_modules', ...name.split('/'), 'package.json'));

function policyFindings(add, policy, root) {
  const packages = [...policy.addons.map((a) => ['allow.addons', a.package]), ...policy.codeGeneration.map((c) => ['allow.codeGeneration', c.package]), ...policy.vm.map((v) => ['allow.vm', v.package])];
  const gone = packages.filter(([, name]) => !installed(root, name));
  if (gone.length) {
    add('warn', withHint(`${some(gone.map(([where, name]) => `${where} names ${name}`))}, not installed in ${path.join(root, 'node_modules')}: whatever is installed there by that name later gets the permission`, 'install the dependencies first, or remove the entry', SEE.policy));
  }
  if (policy.codeGenerationEverywhere) add('warn', withHint('allow.codeGenerationEverywhere: eval and Function work in the whole process, so an injection into a template or an expression runs code', 'name the packages that need it in allow.codeGeneration', SEE.codegen));
  if (policy.childProcess) add('info', withHint('allow.childProcess: a process the app starts is under none of these limits (files, network, code from strings)', null, SEE.policy));
  if (policy.sqlite) add('info', withHint('allow.sqlite: SQL can read and write any file the user may, whatever allow.read and allow.write say', null, SEE.policy));
  if (policy.gate.mode !== 'enforce') add('info', withHint(`gate.mode is "${policy.gate.mode}": requests with two readings are ${policy.gate.mode === 'off' ? 'not looked at' : 'reported and still reach the app'}`, policy.gate.mode === 'report' ? 'once the report is quiet: "gate": { "mode": "enforce" }' : null, SEE.gate));
}

function lockFindings(add, policy, root) {
  if (policy.codeGenerationEverywhere) return;
  const named = policy.codeGeneration.map((c) => c.package);
  const record = `npx lootless-start --codegen record app.js, then review the change to ${LOCK_FILE}`;
  let lock;
  try {
    lock = readLock(policy.dir);
  } catch (e) {
    return add('fail', withHint(e.message.replace(/^\[lootless\] /, ''), e.code === 'LOOTLESS_LOCK_VERSION' ? null : `restore it from version control, or record it again: ${record}`, SEE.codegen));
  }
  if (lock === null) {
    if (named.length) add('fail', withHint(`no ${LOCK_FILE}: ${some(named)} (allow.codeGeneration) will be refused every source`, `record what the app generates: ${record}`, SEE.codegen));
    return;
  }
  const before = add.count();
  const recorded = new Set(lock.values());
  const without = named.filter((n) => !recorded.has(n));
  if (without.length) add('warn', withHint(`${LOCK_FILE} has no source of ${some(without)} (allow.codeGeneration): what ${without.length === 1 ? 'it generates' : 'they generate'} will be refused`, `${record}${FIX_LINE}or remove the entry`, SEE.codegen));
  // vm's callers are recorded by package too, or as the app
  const allowed = new Set(named);
  const left = [...recorded].filter((n) => /^(@[^/\s]+\/)?[^/\s]+$/.test(n) && n !== 'unknown' && !allowed.has(n) && !installed(root, n));
  if (left.length) add('warn', withHint(`${LOCK_FILE} has sources of ${some(left)}, not installed: code recorded for a package that is gone may still be compiled`, `delete ${LOCK_FILE} and record it again: ${record}`, SEE.codegen));
  const dir = path.join(policy.dir, SOURCES_DIR);
  const missing = [];
  const wrong = [];
  for (const [hash, pkg] of lock) {
    let text;
    try {
      text = readText(path.join(dir, `${hash}.txt`), MAX_SOURCE);
    } catch {
      missing.push(hash.slice(0, 12));
      continue;
    }
    if (!sourceMatches(text, hash, pkg)) wrong.push(hash.slice(0, 12));
  }
  if (wrong.length) add('warn', withHint(`${plural(wrong.length, 'file')} in ${SOURCES_DIR} (${some(wrong)}) ${wrong.length === 1 ? 'is' : 'are'} not the source of the hash in the name: a reviewer reads other code than what may run`, record, SEE.codegen));
  if (missing.length) add('info', withHint(`${plural(missing.length, 'source')} of ${LOCK_FILE} (${some(missing)}) ${missing.length === 1 ? 'has' : 'have'} no file in ${SOURCES_DIR}: nobody can read what ${missing.length === 1 ? 'it allows' : 'they allow'}`, record, SEE.codegen));
  let extra = [];
  try {
    extra = readdirSync(dir).filter((f) => /^[0-9a-f]{64}\.txt$/.test(f) && !lock.has(f.slice(0, 64)));
  } catch {}
  if (extra.length) add('info', `${plural(extra.length, 'file')} in ${SOURCES_DIR} for no hash of ${LOCK_FILE}: left over, and allowed nothing`);
  if (add.count() === before) add('ok', `${LOCK_FILE}: ${plural(lock.size, 'source')}, each with its text. Whether the app generates others by now, only a run tells: lootless-start --codegen report app.js`);
}

function hostFindings(add, { entry, root, env, host }) {
  const before = add.count();
  // what holds for whoever starts the app here; the permission model and SIGUSR1 are lootless-start's to set
  const found = hostChecks({ entry: entry ?? path.join(root, 'package.json'), execArgv: [], nodeOptions: env.NODE_OPTIONS ?? '', inspector: false, permission: null, advisories: { mode: 'off' }, ...host });
  for (const f of found) {
    if (f.check === 'root' || f.check === 'inspector') add(f.level, f.message, f.check);
    // the usual state of a development machine, and lootless-start refuses the app these writes
    else if (f.check === 'writable_code') add('info', `the user of this process can write the app's code. lootless-start refuses the app that (outside allow.write); in production make the files read-only as well, for what is not under it`, f.check);
  }
  if (dropPermissionOptions({ ...env })) add('info', 'NODE_OPTIONS has permission options (--allow-*): lootless-start ignores them; plain node takes them', 'node_options');
  if (!sqliteSwitch()) add('warn', `this Node cannot switch node:sqlite off: the app can open any file its user may with it`, 'sqlite');
  if (add.count() === before) add('ok', 'not root, code not writable by this user, no debugger in NODE_OPTIONS');
}

/** One connection through the policy's own guard: null when it opened, else why not. */
function tryConnect(host, port) {
  return new Promise((resolve) => {
    const socket = net.connect({ host, port });
    const done = (why) => {
      clearTimeout(timer);
      socket.destroy();
      resolve(why);
    };
    const timer = setTimeout(() => done(`no answer in ${CONNECT_MS / 1000} seconds`), CONNECT_MS);
    socket.once('connect', () => done(null));
    socket.once('error', (e) => done(e.code === 'ERR_LOOTLESS_EGRESS' ? e.message.split('\n')[0].replace(/^\[lootless\] /, '') : e.code ?? e.message));
  });
}

async function egressFindings(add, policy, connect) {
  if (policy.egress === null) {
    return add('info', withHint('no allow.egress: the app may connect anywhere but to cloud metadata addresses', 'list the destinations: "allow": { "egress": [{ "to": "api.example.com:443", "reason": "..." }] } (lootless-start --learn proposes them)', SEE.egress));
  }
  const entries = policy.egress.map((e) => e.to);
  if (!entries.length) return add('ok', 'allow.egress is empty: every destination is refused, from the first line under lootless-start');
  const targets = [];
  const vague = [];
  for (const to of entries) {
    const { host, range } = parseEgressEntry(to);
    const port = (host ?? range).port;
    // one name or address, and a port: something to connect to
    if (port === null || host?.wildcard || (range && !range.exact)) vague.push(to);
    else targets.push({ to, port, host: host ? host.name : to.replace(/:\d+$/, '').replace(/^\[|\]$/g, '').split('/')[0] });
  }
  if (!connect) return add('info', `allow.egress: ${plural(entries.length, 'destination')}, not tried (--connect opens a connection to each and closes it)`);
  install({ allow: entries, allowMetadata: policy.egressMetadata !== null, mode: 'enforce', log() {}, onRefused() {}, policyFile: policy.file });
  const results = await Promise.all(targets.map(async (t) => ({ ...t, why: await tryConnect(t.host, t.port) })));
  for (const { to, why } of results) if (why) add('warn', withHint(`${visible(to)} could not be reached from here: ${why}`, 'check the name, the port, and the firewall between; from a machine that is not the app\'s, this may be as it should', SEE.egress));
  const open = results.filter((r) => !r.why).length;
  if (open) add('ok', `${plural(open, 'destination')} of allow.egress reached`);
  if (vague.length) add('info', `not tried, no single host and port: ${some(vague)}`);
}

const SOCKET_ERRORS = {
  ENOENT: 'there is no socket at that path: the host is not running, or the volume it shares with the app is not mounted here',
  ECONNREFUSED: 'the socket file is there but nothing listens on it: the host has stopped',
  EACCES: 'this user may not open it: the app and the sandbox host must run as the same user',
  ENOTSOCK: 'it is not a socket',
};

const OTHER = 'it answers, but not as a sandbox host does';

/** Asks a sandbox host for something it refuses by name, which starts nothing, and reads whether it is one. */
export function probeSandboxHost(socketPath, timeoutMs = CONNECT_MS) {
  return new Promise((resolve) => {
    const socket = net.connect(socketPath);
    const done = (why) => {
      clearTimeout(timer);
      socket.destroy();
      resolve(why);
    };
    const timer = setTimeout(() => done(`it did not answer in ${timeoutMs / 1000} seconds`), timeoutMs);
    socket.on('error', (e) => done(SOCKET_ERRORS[e.code] ?? e.code ?? OTHER)); // without a code: what it sent is no frame
    socket.on('close', () => done('it closed the connection without the answer of a sandbox host'));
    onFrames(socket, (m) => done(m?.t === 'x' && m.error === 'bad spawn request' ? null : OTHER), { max: HOST_FRAME });
    socket.on('connect', () => writeFrame(socket, { t: 'spawn', kind: 'doctor' }, HOST_FRAME));
  });
}

/**
 * Everything the doctor finds: { project, entry, policy, findings }.
 * target: the app's entry file or a folder of the project; connect: try the destinations of allow.egress;
 * sandboxHost: the socket of a sandbox host. The rest is for tests.
 */
export async function examine({ target = '.', connect = false, sandboxHost = null, env = process.env, version = process.versions.node, platform = process.platform, now = Date.now(), host = {} } = {}) {
  const findings = [];
  const reporter = (check) => Object.assign((level, message, name = check) => void findings.push({ check: name, level, message }), { count: () => findings.length });
  const given = realpathSync.native(target);
  const entry = statSync(given).isFile() ? given : null;
  const root = projectRoot(entry ?? path.join(given, '_'));
  const onPolicy = reporter('policy');
  let policy = null;
  let usable = true;
  if (isTop(root)) onPolicy('fail', `${root} would be the project, and everything below it readable: lootless-start refuses that. Give the app a folder with a package.json`);
  const file = findPolicy(given);
  const stray = file ? null : strayPolicy(given);
  if (stray) {
    usable = false;
    onPolicy('fail', withHint(`${stray} is not at the project root (${root}), so it would be ignored`, "put it next to the project's lockfile, or pass --root to lootless-start with the folder that holds both", SEE.policy));
  } else if (file) {
    try {
      // a link out of the project (in a pull request, say) would have the doctor read another file and show pieces of it
      const outside = [file, path.join(root, LOCK_FILE), path.join(root, SOURCES_DIR)].map((f) => [f, notInProject(f, root)]).find(([, why]) => why);
      if (outside) throw new PolicyError(path.basename(outside[0]), [{ message: outside[1], fix: 'keep the file itself in the project, where its changes are reviewed' }]);
      policy = loadPolicy(file, entry ? { entry } : {});
      onPolicy('ok', `${file} is valid`);
    } catch (e) {
      if (!(e instanceof PolicyError)) throw e;
      usable = false;
      onPolicy('fail', withHint(e.message.replace(/^\[lootless\] /, ''), null, SEE.policy));
    }
  } else {
    onPolicy('info', withHint(`no lootless.policy.json in ${root}: lootless-start gives the app no exceptions, checks no lock, and limits no destinations`, 'an empty one is { "version": 1 }; lootless-start --learn app.js proposes what the app needs', SEE.policy));
  }
  // the rest of what an unusable policy says is not known: only what does not depend on it is checked
  nodeFindings(reporter('node'), policy, { version, platform, now });
  hostFindings(reporter('host'), { entry, root, env, host });
  if (policy) {
    policyFindings(onPolicy, policy, root);
    lockFindings(reporter('lock'), policy, root);
    await egressFindings(reporter('egress'), policy, connect);
  } else if (!usable) reporter('lock')('info', 'the lock and the destinations were not checked: fix the policy first');
  if (sandboxHost !== null) {
    const why = await probeSandboxHost(sandboxHost);
    const onHost = reporter('sandbox_host');
    if (why) onHost('fail', withHint(`no sandbox host at ${sandboxHost}: ${why}`, 'start it before the app, with its socket on a volume both mount (deploy/docker/compose.yaml)', SEE.isolation));
    else onHost('ok', `a sandbox host answers at ${sandboxHost}`);
  }
  return { project: root, entry, policy: policy?.file ?? null, findings };
}
