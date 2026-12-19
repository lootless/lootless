// compat: an Express app rendering with createTemplates (res.render through the sealed worker)
import express from 'express';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { createTemplates } from '../../src/templates.js';
const here = (p) => fileURLToPath(new URL(p, import.meta.url));
const data = JSON.parse(readFileSync(here('./views/data.json'), 'utf8'));
const templates = createTemplates({ engine: 'ejs', views: here('./views/ejs') });
const app = express();
app.engine('ejs', templates.express);
app.set('view engine', 'ejs');
app.set('views', here('./views/ejs'));
app.get('/', (req, res) => res.render('page', data));
const server = app.listen(0, '127.0.0.1', async () => {
  const page = await (await fetch(`http://127.0.0.1:${server.address().port}/`)).text();
  server.close();
  await templates.close();
  process.stdout.write(JSON.stringify({ page }) + '\n');
});
