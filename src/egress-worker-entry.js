// The egress guard's entry in a worker thread, as it is written; what runs is src/egress-worker.cjs, generated from
// this file (npm run build:egress-worker). src/egress-guard.js puts that file in the NODE_OPTIONS of a worker's env
// (--require, which Node runs for eval workers too), with the options of its creator's guard in LOOTLESS_EGRESS. The
// worker's net and dgram are guarded before its own first line runs. The entry leaves the worker's environment as the
// app gave it, so a child process of the worker does not inherit either.
import { guardWorkerEgress, withoutEntry } from './egress-guard.js';

const carried = process.env.LOOTLESS_EGRESS || '';
delete process.env.LOOTLESS_EGRESS;
const nodeOptions = process.env.NODE_OPTIONS;
if (nodeOptions !== undefined) {
  const rest = withoutEntry(nodeOptions);
  if (rest) process.env.NODE_OPTIONS = rest;
  else delete process.env.NODE_OPTIONS;
}
guardWorkerEgress(carried);
