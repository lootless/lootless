// compat: render the views with createTemplates (each engine in a sealed realm in a worker), as JSON
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { createTemplates } from '../../src/templates.js';
const here = (p) => fileURLToPath(new URL(p, import.meta.url));
const data = JSON.parse(readFileSync(here('./views/data.json'), 'utf8'));
// templates given as strings (no includes: a string template reads no file)
const STRINGS = JSON.parse(readFileSync(here('./views/strings.json'), 'utf8'));
const out = {};
for (const engine of ['ejs', 'pug', 'handlebars', 'nunjucks']) {
  const t = createTemplates({ engine, views: here(`./views/${engine}`), timeoutMs: 5000 });
  try {
    out[engine] = { page: await t.render('page', data), guest: await t.render('page', { ...data, user: null }), string: await t.renderEngineString(STRINGS[engine], data) };
  } catch (e) {
    out[engine] = { error: e.message };
  } finally {
    await t.close();
  }
}
let refused;
try { Function('return 1'); refused = false; } catch { refused = true; }
out.codeGenerationRefused = refused;
process.stdout.write(JSON.stringify(out) + '\n');
