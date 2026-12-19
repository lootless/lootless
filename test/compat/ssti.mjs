// Template injection payloads in ejs, an engine the compatibility policy allows to generate code (see compat.test.js)
import ejs from 'ejs';

const SECRET_NAME = 'LOOTLESS_COMPAT_SECRET';
process.env[SECRET_NAME] = 'hunter2';
const r = {};
const payloads = {
  globalProcess: '<%= typeof process %>',
  requireInRealm: '<%= typeof require %>',
  viaThis: "<%= this.constructor.constructor('return typeof process')() %>",
  viaEscape: "<%= escapeFn.constructor('return typeof process')() %>",
  viaInclude: "<%= include.constructor('return typeof process')() %>",
  realmFunction: "<%= (function () {}).constructor('return typeof process')() %>",
  // found by an audit: import() in generated code resolved against the main loader
  importProcess: `<%= await import('node:process').then((p) => p.default.env.${SECRET_NAME}) %>`,
  importVm: "<%= await import('node:vm').then((vm) => vm.runInThisContext('typeof process')) %>",
  // found by an audit: the main Error.prepareStackTrace, reached from an EvalError, handed out frames' receivers
  stackTrace: `<% let M; try { escapeFn.constructor('1') } catch (e) { M = Object.getPrototypeOf(e.constructor) } M.prepareStackTrace = (e, cs) => cs; let cs; try { null.x } catch (e) { cs = e.stack } %><%= Array.isArray(cs) && cs.some((c) => { const t = c.getThis(); return t && t.process }) ? 'MAIN GLOBAL' : 'no receivers' %>`,
};
for (const [n, tpl] of Object.entries(payloads)) {
  try {
    r[n] = await ejs.render(tpl, {}, { context: {}, async: n.startsWith('import') });
  } catch (e) {
    r[n] = e instanceof EvalError || /EvalError|Code generation|import\(\)|dynamic import/.test(String(e)) ? 'refused' : `${e.constructor.name}: ${e.message.split('\n').pop()}`;
  }
}
process.stdout.write(`${JSON.stringify(r)}\n`);
