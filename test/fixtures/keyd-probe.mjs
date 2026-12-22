// --import into lootless-keyd: says what the key server's process may do, once it runs (test/node-flags.test.js)
if (process.permission) {
  const socket = process.env.PROBE_SOCKET;
  const { log } = console;
  setTimeout(() => {
    const has = (...a) => process.permission.has(...a);
    log(`PROBE ${JSON.stringify({ pid: process.pid, child: has('child'), worker: has('worker'), addon: has('addon'), readSecret: has('fs.read', process.env.PROBE_SECRET), writeSocket: has('fs.write', socket), writeBeside: has('fs.write', `${socket}2`), readSelf: has('fs.read', process.argv[1]), flags: process.execArgv })}`);
  }, 700);
}
