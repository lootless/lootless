// An Express app rendering compiled ejs views (lootless-build) with res.render; compat build.test.js runs it under
// lootless-start, where V8 refuses code generation
const path = require('node:path');
const express = require('express');
const views = require(process.argv[2]);
const data = require('./views/data.json');
const app = express();
app.engine('ejs', views.express);
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views', 'ejs'));
app.get('/', (req, res) => res.render('page', data));
app.get('/missing', (req, res) => res.render('nope', data));
const server = app.listen(0, '127.0.0.1', async () => {
  const base = `http://127.0.0.1:${server.address().port}`;
  const page = await (await fetch(base + '/')).text();
  const missing = (await fetch(base + '/missing')).status;
  server.close();
  process.stdout.write(JSON.stringify({ page, missing }) + '\n');
});
