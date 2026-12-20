// Findings of an audit of createTemplates (2026-12-20), each tried once more: run by templates.test.js under
// lootless-start, with a policy that allows workers. Prints one JSON object.
import { Worker } from 'node:worker_threads';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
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
// (views/audit/escape.ejs)
// engine templates come only from the views folder: each attempt is a file of views/audit
const auditViews = fileURLToPath(new URL('./views/audit', import.meta.url));
const ejs = createTemplates({ engine: 'ejs', views: auditViews, timeoutMs: 5000 });
out.escapeEjs = await tryIt(() => ejs.render('escape'));
// a loop of microtasks after the render returned held the next render, which then failed
out.microtaskLoop = await tryIt(() => ejs.render('microtaskLoop'));
out.afterMicrotaskLoop = await tryIt(() => ejs.render('afterMicrotaskLoop'));
// process.nextTick's stand-in in the realm used queueMicrotask, which was missing
out.queueMicrotask = await tryIt(() => ejs.render('queueMicrotask'));
// error stacks named the files of this machine
out.hostPaths = await tryIt(() => ejs.render('hostPaths'));
await ejs.close();

// the queue was unbounded
const small = createTemplates({ engine: 'ejs', views: auditViews, maxQueue: 2 });
const waiting = [0, 1, 2, 3].map((i) => tryIt(() => small.render(`q${i}`)));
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
const nunjucks = createTemplates({ engine: 'nunjucks', views: auditViews });
out.nunjucksConstructorKey = await tryIt(() => nunjucks.render('constructorKey', { constructor: 'c', a: 1 }));
await nunjucks.close();

// an object that looks like a URL ({ href, protocol }) passed the check for worker URLs
out.duckWorker = await tryIt(() => {
  const w = new Worker({ href: 'data:text/javascript,1', protocol: 'file:', toString: () => 'data:text/javascript,1' });
  w.terminate();
  return 'started';
});
console.log(JSON.stringify(out));
