// Node's internal modules, out of reach in the thread Node keeps for module.register() (src/worker-start.cjs), as it is
// written; what runs is src/loader-thread.cjs, generated from this file (npm run build:egress-worker).
import { closeInternals } from './isolation/seal-internals.js';

closeInternals();
