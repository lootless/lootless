'use strict';
// Starts the app on a free port, makes a few requests, prints what came back as JSON, and closes the server, so that
// the process ends by itself (lootless-start then writes what --codegen record saw). With --inject, it also renders a
// template it was given, as an app that compiles input would: the template injection the lock refuses.
process.env.PORT = '0';
const server = require('../app.js');

server.on('listening', async () => {
  const base = `http://127.0.0.1:${server.address().port}`;
  const out = {};
  const page = await fetch(`${base}/`);
  out.page = { status: page.status, title: /<title>([^<]*)<\/title>/.exec(await page.text())?.[1] ?? null };
  const post = await fetch(`${base}/notes`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"text":"hello"}' });
  out.post = { status: post.status };
  if (process.argv.includes('--inject')) {
    try {
      out.inject = require('ejs').render('<%= global.process.env.SECRET %>', {});
    } catch (e) {
      out.inject = e.message.split('\n')[0];
    }
  }
  server.close(() => process.stdout.write(`${JSON.stringify(out)}\n`));
});
