// Renders compiled templates (lootless-build) and prints them as JSON; compat.test.js runs it under lootless-start
const data = require('./views/data.json');
const out = {};
for (const file of process.argv.slice(2)) {
  const views = require(file);
  out[views.engine] = { page: views.render('page', data), guest: views.render('page', { ...data, user: null }) };
}
let refused;
try { Function('return 1'); refused = false; } catch { refused = true; }
out.codeGenerationRefused = refused;
process.stdout.write(JSON.stringify(out) + '\n');
