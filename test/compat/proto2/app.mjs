const r = {};
const t = async (n, f) => { try { r[n] = String(await f()); } catch (e) { r[n] = `${e.constructor.name}: ${e.message.slice(0, 70)}`; } };
await t('better-sqlite3', async () => { const D = (await import('better-sqlite3')).default; const row = new D(':memory:').prepare('select 1 + 1 as x').get(); return `${row.x} ${row instanceof Object} ${Object.getPrototypeOf(row) === Object.prototype}`; });
await t('ejs', async () => (await import('ejs')).default.render('<p><%= name %></p>', { name: '<b>' }));
await t('main Function still refused', () => new Function('return 1')());
await t('main gadget refused', () => ({}).constructor.constructor('return process')());
await t('direct import of realm refused', async () => (await import('../../../src/codegen-hooks.js')).take('guess'));
console.log(JSON.stringify(r, null, 1));
