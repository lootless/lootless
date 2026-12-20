// compat: templates an attacker wrote (ejs and pug run JavaScript in templates), rendered with createTemplates(...).renderEngineString: what they reach
import { createTemplates } from '../../src/templates.js';
process.env.LOOTLESS_COMPAT_SECRET = 'hunter2';
const ejs = createTemplates({ engine: 'ejs', timeoutMs: 1000, memoryMb: 32 });
const pug = createTemplates({ engine: 'pug', timeoutMs: 3000 });
const r = {};
const t = async (name, src, data = {}, engine = ejs) => {
  try { r[name] = await engine.renderEngineString(src, data); } catch (e) { r[name] = 'ERROR ' + e.message.replace(/^\[lootless\] template \(string\): /, '').slice(0, 120); }
};
await t('globals', '<%= [typeof process.env.LOOTLESS_COMPAT_SECRET, typeof require, typeof Buffer.from, typeof setInterval, typeof fetch].join() %>');
await t('functionChain', "<%= escapeFn.constructor('return typeof require + typeof process.binding + typeof process.mainModule')() %>");
await t('import', "<%= (() => { try { return typeof escapeFn.constructor('return import(\"node:fs\")')(); } catch (e) { return 'refused' } })() %>");
await t('prototypes', '<% try { Object.prototype.polluted = 1; String.prototype.trim = () => "x"; } catch (e) {} %><%= [({}).polluted, " a ".trim()].join() %>');
await t('globalBinding', '<% try { JSON = null } catch (e) {} try { globalThis.stash = 1 } catch (e) {} %><%= [typeof JSON, typeof globalThis.stash].join() %>');
await t('stackTrace', "<% let cs; try { Error.prepareStackTrace = (e, s) => s } catch (e) {} try { null.x } catch (e) { cs = e.stack } %><%= typeof cs %>");
await t('rejection', "<% Promise.reject(new Error('x')); (async () => { throw 1 })(); %>survived");
await t('loop', '<% while (true) {} %>');
await t('afterLoop', '<%= 1 + 1 %>');
await t('memory', '<% const a = []; while (true) a.push("x".repeat(1e6) + Math.random()) %>');
await t('afterMemory', '<%= 2 + 2 %>');
// one template cannot see what another left (a realm each); the same template sees its own realm
await t('leaveA', "<% escapeFn.left = locals.secret %>left", { secret: 'from A' });
await t('readB', '<%= typeof escapeFn.left %>');
await t('date', '<%= d instanceof Date ? d.getUTCFullYear() : typeof d %>', { d: new Date(Date.UTC(2026, 0, 1)) });
await t('functionData', '<%= typeof f %>', { f() {} });
// pug runs JavaScript in templates too ("- code", "#{expr}")
await t('pugGlobals', '= [typeof process.env.LOOTLESS_COMPAT_SECRET, typeof require, typeof fetch].join()', {}, pug);
await t('pugFunctionChain', "= (function () {}).constructor('return typeof require + typeof process.mainModule')()", {}, pug);
await ejs.close();
await pug.close();
let refused;
try { Function('1'); refused = false; } catch { refused = true; }
r.mainRefusesCodeGeneration = refused;
r.mainPrototypes = [({}).polluted, ' a '.trim()].join();
process.stdout.write(JSON.stringify(r, null, 1) + '\n');
