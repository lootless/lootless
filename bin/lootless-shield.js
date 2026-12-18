#!/usr/bin/env node
// Run Shield in front of any HTTP app (Node, Python, Ruby, PHP, ...) from a JSON config file.
//
//   npx lootless-shield shield.json
//
//   {
//     "listen": { "port": 8080, "host": "0.0.0.0", "workers": 4 },
//     "upstream": "http://127.0.0.1:3000",
//     "allowedHosts": ["example.com"],
//     "trustProxy": true
//   }
//
// Every other key is a createShield option. Unknown keys are fatal, like everywhere else in Lootless.
import { readFileSync } from 'node:fs';
import { createShield } from '../src/shield.js';
import { serveCluster } from '../src/cluster.js';
import { positiveInt, checkKeys } from '../src/ratelimit.js';

const file = process.argv[2];
if (!file || process.argv.length > 3) {
  process.stderr.write('usage: lootless-shield <config.json>\n');
  process.exit(2);
}
const config = JSON.parse(readFileSync(file, 'utf8'));
const { listen = {}, ...options } = config;
checkKeys('listen', listen, new Set(['port', 'host', 'workers']));
const port = positiveInt('listen.port', listen.port ?? 8080);
const workers = positiveInt('listen.workers', listen.workers ?? 1);
if (listen.host !== undefined && typeof listen.host !== 'string') throw new TypeError('[lootless] listen.host must be a string');
createShield(options); // validate in the primary so a bad config fails once, before forking

const start = async () => {
  const server = await createShield(options).listen(port, listen.host ?? '127.0.0.1');
  process.stderr.write(`[lootless:shield] ${process.pid} listening on ${listen.host ?? '127.0.0.1'}:${port}\n`);
  return server;
};
if (workers === 1) await start();
else await serveCluster(start, { workers });
