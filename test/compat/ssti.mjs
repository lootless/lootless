// Template injection payloads in ejs, an engine the compatibility policy allows to generate code (see compat.test.js)
import ejs from 'ejs';

const r = {};
for (const [n, tpl] of Object.entries({
  globalProcess: '<%= typeof process %>',
  requireInRealm: '<%= typeof require %>',
  viaThis: "<%= this.constructor.constructor('return typeof process')() %>",
  viaEscape: "<%= escapeFn.constructor('return typeof process')() %>",
  viaInclude: "<%= include.constructor('return typeof process')() %>",
  realmFunction: "<%= (function () {}).constructor('return typeof process')() %>",
})) {
  try {
    r[n] = ejs.render(tpl, {}, { context: {} });
  } catch (e) {
    r[n] = e instanceof EvalError || /EvalError|Code generation/.test(String(e)) ? 'refused' : `${e.constructor.name}: ${e.message.split('\n').pop()}`;
  }
}
process.stdout.write(`${JSON.stringify(r)}\n`);
