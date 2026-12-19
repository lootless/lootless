// Regressions from an internal whole-codebase security audit (2026-12-19).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import http from 'node:http';
import { html, sql } from '../src/index.js';
import { createShield } from '../src/shield.js';
import { dbAdapters } from '../src/isolation/index.js';

const SRC = (f) => JSON.stringify(new URL(`../src/${f}`, import.meta.url).href);
const runScript = (script) => new Promise((resolve) => {
  const child = spawn(process.execPath, ['--input-type=module', '-e', script], { stdio: ['ignore', 'pipe', 'pipe'] });
  let out = '';
  let err = '';
  child.stdout.on('data', (c) => { out += c; });
  child.stderr.on('data', (c) => { err += c; });
  child.on('exit', (code) => resolve({ code, out, err }));
});

test('lockdown: kill arguments that change between check and use cannot start the inspector', { skip: process.platform === 'win32' && 'no SIGUSR1 on Windows' }, async () => {
  const r = await runScript(`
    import os from 'node:os';
    import { lockdown } from ${SRC('lockdown.js')};
    lockdown({ strict: true });
    const USR1 = os.constants.signals.SIGUSR1;
    const out = [];
    for (const [name, f] of [
      ['valueOf signal (_kill)', () => process._kill(process.pid, { valueOf: () => USR1 })],
      ['string signal (_kill)', () => process._kill(process.pid, String(USR1))],
      ['valueOf pid (_kill)', () => process._kill({ valueOf: () => process.pid }, USR1)],
      ['valueOf signal (kill)', () => process.kill(process.pid, { valueOf: () => USR1 })],
    ]) { try { f(); out.push(name + ': sent'); } catch (e) { out.push(name + ': ' + (e.message.includes('lockdown') ? 'refused' : 'failed')); } }
    setTimeout(() => { console.log(JSON.stringify(out)); process.exit(0); }, 300);`);
  const out = JSON.parse(r.out);
  for (const line of out) assert.doesNotMatch(line, /: sent$/, line);
  assert.doesNotMatch(r.err, /Debugger listening/);
});

test("lockdown: Node's and the web platform's classes are covered too", async () => {
  const r = await runScript(`
    import http from 'node:http';
    import net from 'node:net';
    import { lockdown } from ${SRC('lockdown.js')};
    lockdown();
    const t = (o) => { try { o.polluted = 1; return 'allowed'; } catch { return 'refused'; } };
    console.log(JSON.stringify([EventTarget.prototype, Event.prototype, DOMException.prototype, ReadableStream.prototype, MessagePort.prototype, http.Agent.prototype, http.IncomingMessage.prototype, net.Socket.prototype].map(t)));`);
  assert.deepEqual(JSON.parse(r.out), Array(8).fill('refused'));
});

test('shield: headers with underscores are dropped (CGI-style upstreams read them as their dashed names)', async () => {
  let seen;
  const up = http.createServer((req, res) => {
    seen = req.headers;
    res.end('ok');
  });
  await new Promise((r) => up.listen(0, '127.0.0.1', r));
  const events = [];
  const shield = createShield({ upstream: `http://127.0.0.1:${up.address().port}`, env: 'development', onEvent: (e) => events.push(e) });
  const srv = await shield.listen(0);
  try {
    await new Promise((resolve, reject) => {
      const req = http.request({ host: '127.0.0.1', port: srv.address().port, path: '/', headers: { host: 'localhost', X_Real_IP: '10.0.0.1', X_HTTP_Method_Override: 'DELETE', X_Original_URL: '/admin', X_Forwarded_Prefix: '/evil', CF_Connecting_IP: '10.0.0.1', My_Header: 'x' } }, (res) => {
        res.resume();
        res.on('end', resolve);
      });
      req.on('error', reject);
      req.end();
    });
    for (const k of Object.keys(seen)) assert.ok(!k.includes('_'), `${k} reached the upstream`);
    assert.ok(events.some((e) => e.type === 'header_stripped' && /x_real_ip/.test(e.detail)));
  } finally {
    srv.close();
    up.close();
  }
});

test('mysql adapter: values go to the server separately (query() substituted them by every "?" in the text)', async () => {
  const calls = [];
  const adapter = dbAdapters.mysql({ execute: async (text, values) => { calls.push({ text, values }); return [[]]; } });
  await adapter.query(sql`SELECT * FROM t WHERE title <> 'untitled?' AND body LIKE ${"' OR 1=1 OR '"} AND ok = ${true}`);
  assert.deepEqual(calls, [{ text: "SELECT * FROM t WHERE title <> 'untitled?' AND body LIKE ? AND ok = ?", values: ["' OR 1=1 OR '", 1] }]);
  assert.throws(() => dbAdapters.mysql({ query() {} }), /execute/);
});

test('html: "<!--<script" inside a script is refused (the browser would not end the script where it seems to)', () => {
  assert.throws(() => html`<script nonce="${'n'}"><!--<script></script>\n${'alert(document.domain)'}\n</script>`, /not supported/);
  assert.throws(() => html`<script><!--${'x'}<script></script>${'y'}</script>`, /not supported|forbidden/); // a hole in a script is refused anyway
  assert.doesNotThrow(() => html`<script>const s = '<!-- -->'; if (a < b) {}</script><p>${'ok'}</p>`);
  assert.doesNotThrow(() => html`<script><!-- x --></script><script></script><p>${'ok'}</p>`);
});
