// Run by test/hostcheck.test.js, directly and under bin/lootless-start: prints the host check findings.
import { hostChecks } from '../../src/hostcheck.js';

console.log(JSON.stringify(hostChecks().map((f) => f.check)));
