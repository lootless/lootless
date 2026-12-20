const ejs = (await import('ejs')).default;
const r = {};
for (const [n, tpl] of Object.entries({
  globalProcess: '<%= typeof process %>',
  globalThisProcess: '<%= typeof globalThis.process %>',
  viaThis: "<%= this.constructor.constructor('return typeof process')() %>",
  viaLocals: "<%= locals.constructor.constructor('return typeof process')() %>",
  viaEscape: "<%= escapeFn.constructor('return typeof process')() %>",
  viaInclude: "<%= include.constructor('return 1')() %>",
  realmFunction: "<%= (function(){}).constructor('return typeof process')() %>",
  requireInRealm: '<%= typeof require %>',
})) {
  try { r[n] = ejs.render(tpl, { x: 1 }, { context: {} }); } catch (e) { r[n] = `${e.constructor.name}: ${e.message.split('\n').pop().slice(0, 60)}`; }
}
console.log(JSON.stringify(r, null, 1));
