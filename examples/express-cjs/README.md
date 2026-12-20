# An existing Express app, adopting Lootless

An ordinary Express 5 app in CommonJS: ejs views compiled at run time, and notes written to `data/`. It goes through the steps of [docs/ADOPTING.md](../../docs/ADOPTING.md) with one line of Lootless code (`lockdown()` in `app.js`); the rest is `lootless-start`, [`lootless.policy.json`](lootless.policy.json), and [`shield.json`](shield.json).

```sh
npm install
npm test                                        # runs every step of the guide against this app
npx lootless-start --codegen record app.js      # step 4: open http://127.0.0.1:3000, add a note, then Ctrl+C
NODE_ENV=production npx lootless-start app.js   # step 5
npx lootless-shield shield.json                 # step 1, in another terminal: http://localhost:8080
```

A real app commits `lootless.codegen.lock`. This one ignores it: its test records the lock on whichever system runs it, because a lock holds template paths with that system's path separator.
