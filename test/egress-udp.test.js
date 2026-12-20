// Egress over UDP (dgram): send() and connect() are checked as TCP connections are, names resolved once and the
// datagram sent to the address that was checked.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';

const EGRESS = new URL('../src/egress.js', import.meta.url).href;

function run(policy) {
  const script = `
    import dgram from 'node:dgram';
    import { guardEgress } from ${JSON.stringify(EGRESS)};
    guardEgress({ ...${JSON.stringify(policy)}, log() {} });
    const server = dgram.createSocket('udp4');
    const got = [];
    server.on('message', (m) => got.push(String(m)));
    await new Promise((r) => server.bind(0, '127.0.0.1', r));
    const port = server.address().port;
    const sock = dgram.createSocket('udp4');
    const send = (...args) => new Promise((resolve) => sock.send(...args, (err) => resolve(err ? err.code : 'sent')));
    const out = {
      literal: await send('a', port, '127.0.0.1'),
      offsets: await send(Buffer.from('xbx'), 1, 1, port, '127.0.0.1'),
      noAddress: await send('c', port),
      metadata: await send('d', 80, '169.254.169.254'),
      named: await send('e', port, 'localhost'),
    };
    const other = dgram.createSocket('udp4');
    out.connectMetadata = await new Promise((resolve) => other.connect(80, '169.254.169.254', (err) => resolve(err ? err.code : 'connected')));
    await new Promise((r) => setTimeout(r, 100));
    out.received = got.sort();
    console.log(JSON.stringify(out));
    process.exit(0);
  `;
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', script], { encoding: 'utf8', timeout: 20_000 });
  return JSON.parse(r.stdout.trim().split('\n').pop() || JSON.stringify({ stderr: r.stderr }));
}

test('[egress] UDP: metadata refused always; with an allow list, only listed destinations', () => {
  const open = run({});
  assert.deepEqual([open.literal, open.offsets, open.noAddress, open.metadata, open.named, open.connectMetadata], ['sent', 'sent', 'sent', 'ERR_LOOTLESS_EGRESS', 'sent', 'ERR_LOOTLESS_EGRESS'], JSON.stringify(open));
  assert.deepEqual(open.received, ['a', 'b', 'c', 'e']);

  const listed = run({ allow: ['api.example.test'] });
  assert.deepEqual([listed.literal, listed.offsets, listed.noAddress, listed.metadata, listed.named], ['ERR_LOOTLESS_EGRESS', 'ERR_LOOTLESS_EGRESS', 'ERR_LOOTLESS_EGRESS', 'ERR_LOOTLESS_EGRESS', 'ERR_LOOTLESS_EGRESS'], JSON.stringify(listed));
  assert.deepEqual(listed.received, []);

  const loopback = run({ allow: ['127.0.0.1'] });
  assert.deepEqual([loopback.literal, loopback.noAddress, loopback.named], ['sent', 'sent', 'sent'], JSON.stringify(loopback));
});
