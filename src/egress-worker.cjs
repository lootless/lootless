// The egress guard's entry in a worker thread: src/egress.js puts it in the NODE_OPTIONS of a worker's env (--require,
// which Node runs for eval workers too), with the options of its creator's guard in LOOTLESS_EGRESS. The worker's net
// and dgram are guarded before its own first line runs. The entry leaves the worker's environment as the app gave it,
// so a child process of the worker does not inherit either.
'use strict';
const { guardWorkerEgress, withoutEntry } = require('./egress.js');

const carried = process.env.LOOTLESS_EGRESS || '';
delete process.env.LOOTLESS_EGRESS;
const nodeOptions = process.env.NODE_OPTIONS;
if (nodeOptions !== undefined) {
  const rest = withoutEntry(nodeOptions);
  if (rest) process.env.NODE_OPTIONS = rest;
  else delete process.env.NODE_OPTIONS;
}
guardWorkerEgress(carried);
