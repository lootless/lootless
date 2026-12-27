# A Next.js app with Lootless around it

A small Next.js 16 app (static and per-request pages, a server action, a route handler, `proxy.js`), without a line of Lootless code in it. It runs behind Shield as it is, and under `lootless-start` as a standalone build. [docs/ADOPTING.md](../../docs/ADOPTING.md#nextjs) explains the steps; [the test](test/next.test.mjs) runs them.

```sh
npm install --ignore-scripts
npm test                                # builds the app, and checks everything below

npm run build
npm run bundle /tmp/app                 # what goes on the server: a folder of its own, outside this project
START=$PWD/node_modules/lootless/bin/lootless-start.js    # on a server: npm install -g lootless, then lootless-start
cd /tmp/app
HOSTNAME=127.0.0.1 node $START --codegen record server.js             # open every page, then Ctrl+C
HOSTNAME=127.0.0.1 NODE_ENV=production node $START server.js          # http://127.0.0.1:3000
```

`npx lootless-shield shield.json`, here in another terminal, puts Shield in front: http://localhost:8080.

[`lootless/`](lootless) holds the policy of the server, and `bundle` copies it there. A real app keeps `lootless.codegen.lock` and `lootless.codegen.sources/` in that folder too, copied back after recording. This one ignores them: its test records them.
