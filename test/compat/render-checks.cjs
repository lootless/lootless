// compat build.test.js: an async ejs build, and the error a compiled ejs template throws
const data = require('./views/data.json');
(async () => {
  const asyncViews = require(process.argv[2]);
  const pending = asyncViews.render('page', data);
  let error;
  try {
    require(process.argv[3]).render('broken', {});
  } catch (e) {
    error = e.message;
  }
  // ejs itself, for comparison, only where it can compile (not under lootless-start)
  let asyncDirect = null;
  if (process.argv[4] === 'direct') {
    const path = require('node:path');
    asyncDirect = await require('ejs').renderFile(path.join(__dirname, 'views', 'ejs-async', 'page.ejs'), data, { async: true });
  }
  process.stdout.write(JSON.stringify({ asyncIsPromise: pending instanceof Promise, asyncPage: await pending, asyncDirect, error }) + '\n');
})();
