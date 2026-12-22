// Writes src/node-advisories.json: the known vulnerabilities of the Node versions Lootless runs on, with the release
// of each line that fixed them, and when each line's support ends. src/node-version.js compares the running Node with it.
//
//   npm run update:node-advisories              fetch and write; then review the diff
//   npm run update:node-advisories -- --check   only say whether the file is current (exit 1 when it is not)
//
// No single source is complete, so three of the Node project's are read together:
//   - the changelogs (doc/changelogs), which name each CVE a release fixes, with its severity, on the day;
//   - nodejs/security-wg vuln/core/index.json: the machine-readable list, sometimes months behind;
//   - the vulnerability posts of nodejs.org: every CVE they announce must have come out of the other two or be listed in
//     ANNOUNCED below, else this stops. (CVE-2026-143945 was fixed in a regular release and announced afterwards.)
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const OUT = fileURLToPath(new URL('../src/node-advisories.json', import.meta.url));
const RAW = 'https://raw.githubusercontent.com/nodejs';
const POSTS = 'apps/site/pages/en/blog/vulnerability';
// the oldest version of each line that package.json's engines accept
const OLDEST = { 22: '22.19.0' };
const oldest = (major) => OLDEST[major] ?? `${major}.0.0`;
// posts older than every version above
const POSTS_SINCE = '2025-07-16';

// fixed in a release whose changelog does not name the CVE: taken from the post by hand
const ANNOUNCED = [
  { cve: 'CVE-2026-143945', severity: 'critical', title: 'JSON.parse: memory corruption on malformed input, remote code execution', fixed: { 26: '26.15.1' } }, // december-2026-json-parse-vulnerability
  // openssl-fixes-in-regular-releases-jan2026: the first release of each line with OpenSSL 3.5.5
  { cve: 'CVE-2025-11187', severity: 'medium', title: 'OpenSSL: stack buffer overflow in PBMAC1 verification of a PFX file', fixed: { 22: '22.22.1', 24: '24.13.1', 25: '25.6.0' } },
  { cve: 'CVE-2025-69421', severity: 'low', title: 'OpenSSL: NULL pointer dereference in a crafted PFX file', fixed: { 22: '22.22.1', 24: '24.13.1', 25: '25.6.0' } },
  { cve: 'CVE-2026-22795', severity: 'low', title: 'OpenSSL: type confusion in a crafted PFX file', fixed: { 22: '22.22.1', 24: '24.13.1', 25: '25.6.0' } },
];

const SEVERITIES = ['critical', 'high', 'medium', 'low'];
const get = async (url) => {
  const res = await fetch(url, { headers: { 'user-agent': 'node-advisories-update' } });
  if (!res.ok) throw new Error(`${url}: ${res.status}`);
  return res.text();
};
const parts = (v) => v.split('.').map(Number);
const later = (a, b) => {
  const [x, y] = [parts(a), parts(b)];
  for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] > y[i];
  return false;
};
// one line of plain text, whatever the source holds: it is printed in terminals and logs
const plain = (s) => s.replace(/\\(.)/g, '$1').replace(/[`*]/g, '').replace(/[^\x20-\x7e]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 140);

const list = new Map();
/** Adds what a source says of a CVE in one line. A fix named by two releases of a line counts from the later one. */
function add({ cve, severity, title, better, permission, platforms }, major, version) {
  if (!/^CVE-\d{4}-\d{4,}$/.test(cve) || !SEVERITIES.includes(severity) || !/^\d+\.\d+\.\d+$/.test(version)) throw new Error(`unexpected entry: ${cve} ${severity} ${version}`);
  if (!later(version, oldest(major))) return;
  let e = list.get(cve);
  if (!e) list.set(cve, (e = { cve, severity, title, fixed: {} }));
  if (SEVERITIES.indexOf(severity) < SEVERITIES.indexOf(e.severity)) e.severity = severity;
  if (better) e.title = title;
  if (permission) e.permission = true;
  if (platforms) e.platforms = platforms;
  if (!e.fixed[major] || later(version, e.fixed[major])) e.fixed[major] = version;
}

const today = new Date().toISOString().slice(0, 10);
const schedule = JSON.parse(await get(`${RAW}/Release/main/schedule.json`));
const lines = {};
for (const [name, s] of Object.entries(schedule)) {
  const major = Number(name.slice(1));
  if ((major === 22 || major >= 24) && s.start <= today) lines[major] = { end: s.end };
}

const [core, posts, ...changelogs] = await Promise.all([
  get(`${RAW}/security-wg/main/vuln/core/index.json`).then(JSON.parse),
  get(`https://api.github.com/repos/nodejs/nodejs.org/contents/${POSTS}`).then(JSON.parse),
  ...Object.keys(lines).map((major) => get(`${RAW}/node/main/doc/changelogs/CHANGELOG_V${major}.md`)),
]);

Object.keys(lines).forEach((major, i) => {
  const sections = changelogs[i].split(/^## (?=\d{4}-\d\d-\d\d, Version )/m).slice(1);
  if (!sections.length) throw new Error(`no releases found in the changelog of ${major}`);
  lines[major].latest = /Version (\d+\.\d+\.\d+)/.exec(sections[0])[1];
  for (const s of sections) {
    const version = /Version (\d+\.\d+\.\d+)/.exec(s)[1];
    // * (CVE-2026-123863) http2: release headers when a stream is removed (Name) - High
    for (const m of s.split(/^### Commits/m)[0].matchAll(/^\* \**\((CVE-\d{4}-\d+)\)\** (.+)$/gm)) {
      const t = /^(.*?)(?:\s*\([^()]*\))?\s*[-\u2013\u2014]\s*\**(critical|high|medium|low)\**\s*$/i.exec(m[2]);
      if (!t) continue; // without a severity: security-wg's list has it, or the check of the posts below stops
      const title = plain(t[1]);
      add({ cve: m[1], severity: t[2].toLowerCase(), title, permission: /^(?:permission|src,permission|lib,permission)\b/i.test(title) }, major, version);
    }
  }
});

for (const c of Object.values(core)) {
  for (const m of (c.patched ?? '').matchAll(/\^\s*((\d+)\.\d+\.\d+)/g)) {
    if (!lines[m[2]]) continue;
    const text = c.overview ?? c.description ?? '';
    // what the vulnerability is; a changelog names the change that fixed it
    const described = Boolean(c.description && c.overview && c.description !== c.overview);
    const platforms = c.affectedEnvironments?.includes('all') ? undefined : c.affectedEnvironments;
    for (const cve of c.cve) {
      const severity = c.severity === 'unknown' ? 'medium' : c.severity;
      add({ cve, severity, title: plain(described ? c.description : text), better: described, permission: /permissions? model|permission api/i.test(text), platforms }, m[2], m[1]);
    }
  }
}
for (const a of ANNOUNCED) for (const [major, version] of Object.entries(a.fixed)) add(a, major, version);

const missing = [];
await Promise.all(posts.filter((p) => /-20(2[5-9]|[3-9]\d)-|-20(2[5-9]|[3-9]\d)\.|jan20|^\w+-20/.test(p.name)).map(async (p) => {
  const text = await get(`${RAW}/nodejs.org/main/${POSTS}/${p.name}`);
  if ((/^date: ['"]?(\d{4}-\d\d-\d\d)/m.exec(text)?.[1] ?? '9999') < POSTS_SINCE) return;
  // a heading may also name an older CVE, whose fix it completes: one of them listed is enough
  for (const [h] of text.matchAll(/^#{2,4} .*CVE-\d{4}-\d+.*$/gm)) {
    const cves = h.match(/CVE-\d{4}-\d+/g);
    if (!cves.some((cve) => list.has(cve))) missing.push(`${cves.join(', ')} (${p.name})`);
  }
}));
if (missing.length) {
  console.error(`announced, but in neither list; add to ANNOUNCED in this file what the post says:\n  ${[...new Set(missing)].join('\n  ')}`);
  process.exit(1);
}

const entries = [...list.values()].sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || b.cve.localeCompare(a.cve, 'en', { numeric: true }));
const text = (reviewed) => `{\n  "reviewed": "${reviewed}",\n  "lines": ${JSON.stringify(lines)},\n  "vulnerabilities": [\n${entries.map((e) => `    ${JSON.stringify(e)}`).join(',\n')}\n  ]\n}\n`;
let was = '';
try {
  was = readFileSync(OUT, 'utf8').replace(/\r\n/g, '\n');
} catch {}
const facts = (t) => t.replace(/"reviewed": "[^"]*"/, '').replace(/,"latest":"[^"]*"/g, '');
const current = facts(was) === facts(text(today));
console.log(`${entries.length} vulnerabilities; ${Object.entries(lines).map(([m, l]) => `${m}: ${l.latest}`).join(', ')}; ${current ? 'nothing new' : 'changed'}`);
if (process.argv.includes('--check')) process.exit(current ? 0 : 1);
writeFileSync(OUT, text(today));
