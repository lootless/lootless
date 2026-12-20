// compat: templates an attacker wrote (ejs and pug run JavaScript in templates), rendered by createTemplates: what they
// reach. Engine templates come only from the views folder (views/attacks), as a template injection would put them there.
import { fileURLToPath } from 'node:url';
import { createTemplates } from '../../src/templates.js';
process.env.LOOTLESS_COMPAT_SECRET = 'hunter2';
const views = fileURLToPath(new URL('./views/attacks', import.meta.url));
const ejs = createTemplates({ engine: 'ejs', views, timeoutMs: 1000, memoryMb: 32 });
const pug = createTemplates({ engine: 'pug', views, timeoutMs: 3000 });
const r = {};
const t = async (name, data = {}, engine = ejs) => {
  try { r[name] = await engine.render(name, data); } catch (e) { r[name] = 'ERROR ' + e.message.replace(/^\[lootless\] template "[^"]+": /, '').slice(0, 120); }
};
for (const name of ['globals', 'functionChain', 'import', 'prototypes', 'globalBinding', 'stackTrace', 'rejection', 'loop', 'afterLoop', 'memory', 'afterMemory']) await t(name);
await t('date', { d: new Date(Date.UTC(2026, 0, 1)) });
await t('functionData', { f() {} });
// pug runs JavaScript in templates too ("- code", "#{expr}")
await t('pugGlobals', {}, pug);
await t('pugFunctionChain', {}, pug);
// release-candidate audit (AUDITS #26): what one render could leave for the next
await t('pugRuntime', {}, pug);
await t('pugVictim', { token: 'S3CRET' }, pug);
await t('escapeStash', { token: 'S3CRET-A' });
await t('escapeRead');
await t('victim', { token: 'tok>SECRET-A' });
await t('regexpPeek');
await t('timers');
await t('iteratorProtos');
await ejs.close();
await pug.close();
let refused;
try { Function('1'); refused = false; } catch { refused = true; }
r.mainRefusesCodeGeneration = refused;
r.mainPrototypes = [({}).polluted, ' a '.trim()].join();
process.stdout.write(JSON.stringify(r, null, 1) + '\n');
