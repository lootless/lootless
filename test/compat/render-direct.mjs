// Renders the same templates with each engine as usual (code generation allowed), for compat.test.js to compare
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
const require = createRequire(import.meta.url);
const here = (p) => fileURLToPath(new URL(p, import.meta.url));
const data = JSON.parse(readFileSync(here('./views/data.json'), 'utf8'));
const guest = { ...data, user: null };
const ejs = require('ejs');
const pug = require('pug');
const handlebars = require('handlebars').create();
const nunjucks = require('nunjucks');
const out = {};
const ejsRender = (d) => ejs.render(readFileSync(here('./views/ejs/page.ejs'), 'utf8'), d, { filename: here('./views/ejs/page.ejs'), root: here('./views/ejs') });
out.ejs = { page: ejsRender(data), guest: ejsRender(guest) };
const pugFile = here('./views/pug/page.pug');
out.pug = { page: pug.renderFile(pugFile, { ...data, basedir: here('./views/pug') }), guest: pug.renderFile(pugFile, { ...guest, basedir: here('./views/pug') }) };
for (const p of ['head', 'foot']) handlebars.registerPartial(`partials/${p}`, readFileSync(here(`./views/handlebars/partials/${p}.hbs`), 'utf8'));
const hbs = handlebars.compile(readFileSync(here('./views/handlebars/page.hbs'), 'utf8'));
out.handlebars = { page: hbs(data), guest: hbs(guest) };
const env = new nunjucks.Environment(new nunjucks.FileSystemLoader(here('./views/nunjucks')));
out.nunjucks = { page: env.render('page.njk', data), guest: env.render('page.njk', guest) };
// the same templates given as strings
const STRINGS = JSON.parse(readFileSync(here('./views/strings.json'), 'utf8'));
out.ejs.string = ejs.render(STRINGS.ejs, data);
out.pug.string = pug.render(STRINGS.pug, data);
out.handlebars.string = handlebars.compile(STRINGS.handlebars)(data);
out.nunjucks.string = new nunjucks.Environment().renderString(STRINGS.nunjucks, data);
process.stdout.write(JSON.stringify(out) + '\n');
