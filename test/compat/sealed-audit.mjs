// Findings of an audit of createTemplates (2026-12-20), each tried once more: run by templates.test.js under
// lootless-start, with a policy that allows workers. Prints one JSON object.
import { Worker } from 'node:worker_threads';
import { readFileSync } from 'node:fs';
import { createTemplates } from '../../src/templates.js';

const out = {};
const tryIt = async (f) => {
  try {
    return String(await f());
  } catch (e) {
    // the last line of the message, before the fix and see lines a refusal ends with (src/hints.js)
    return 'ERROR ' + String(e?.message ?? e).split('\n').filter((l) => !/^( {2}(fix|see): | {7}\S)/.test(l)).pop();
  }
};

// A stack overflow inside V8's formatting of a stack handed template code an error of the worker's realm, whose
// constructor turned strings into code there
const escape = `(() => {
  let hit = null;
  const probe = () => { try { new Error('x').stack; } catch (e) { if (e && typeof e === 'object' && !(e instanceof Error)) hit = e; } };
  const rec = () => { try { rec(); } catch (e) {} if (!hit) probe(); };
  rec();
  if (!hit) return 'no worker error';
  let code;
  try { code = 'ESCAPED ' + typeof hit.constructor.constructor('return process')(); } catch (e) { code = 'refused'; }
  // under lootless-start the worker generates no code either: what was left was changing the worker's built-ins
  // (String.prototype.startsWith read another render's reply)
  const workerObject = Object.getPrototypeOf(Object.getPrototypeOf(hit));
  const workerString = Object.getPrototypeOf(hit.message);
  let changed;
  try { workerString.startsWith = () => true; changed = workerString.startsWith === String.prototype.startsWith ? 'unchanged' : 'CHANGED'; } catch (e) { changed = 'unchanged'; }
  return code + ',' + changed + ',' + Object.isFrozen(workerObject);
})()`;
const ejs = createTemplates({ engine: 'ejs', root: '.', timeoutMs: 5000 });
out.escapeEjs = await tryIt(() => ejs.renderEngineString(`<%- ${escape} %>`));
// a loop of microtasks after the render returned held the next render, which then failed
out.microtaskLoop = await tryIt(() => ejs.renderEngineString(`<% const f = () => Promise.resolve().then(f); f(); %>returned`));
out.afterMicrotaskLoop = await tryIt(() => ejs.renderEngineString('<%= 1 + 1 %>'));
// process.nextTick's stand-in in the realm used queueMicrotask, which was missing
out.queueMicrotask = await tryIt(() => ejs.renderEngineString('<%= typeof queueMicrotask %>'));
// error stacks named the files of this machine
out.hostPaths = await tryIt(() => ejs.renderEngineString('<%= new Error("x").stack %>'));
await ejs.close();

// the queue was unbounded
const small = createTemplates({ engine: 'ejs', root: '.', maxQueue: 2 });
const waiting = [0, 1, 2, 3].map((i) => tryIt(() => small.renderEngineString(`<%= ${i} %>`)));
out.queue = (await Promise.all(waiting)).map((r) => (r.startsWith('ERROR') ? (/maxQueue/.test(r) ? 'full' : r) : r)).join();
await small.close();

// pug read its compile options from the data (self, globals), and kept them for the next render of that template
const pug = createTemplates({ engine: 'pug', views: './views', timeoutMs: 5000 });
const data = JSON.parse(readFileSync(new URL('./views/data.json', import.meta.url), 'utf8'));
const victimBefore = await tryIt(() => pug.render('pug/page', data));
out.pugPoison = await tryIt(() => pug.render('pug/page', { ...data, self: true, globals: ['items'], items: [] }));
out.pugVictimSame = String((await tryIt(() => pug.render('pug/page', data))) === victimBefore);
await pug.close();

// a data key named constructor made nunjucks fail
const nunjucks = createTemplates({ engine: 'nunjucks', root: '.' });
out.nunjucksConstructorKey = await tryIt(() => nunjucks.renderEngineString('{{ constructor }}-{{ a }}', { constructor: 'c', a: 1 }));
await nunjucks.close();

// an object that looks like a URL ({ href, protocol }) passed the check for worker URLs
out.duckWorker = await tryIt(() => {
  const w = new Worker({ href: 'data:text/javascript,1', protocol: 'file:', toString: () => 'data:text/javascript,1' });
  w.terminate();
  return 'started';
});
console.log(JSON.stringify(out));
