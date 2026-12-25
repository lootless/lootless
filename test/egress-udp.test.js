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
    // a refused connect is an 'error' of the socket, as a failed one is
    out.connectMetadata = await new Promise((resolve) => { other.once('error', (e) => resolve(e.code)); other.connect(80, '169.254.169.254', () => resolve('connected')); });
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

test("[egress] UDP audit (0.10.0): Node's own errors stay synchronous, a connected socket sends as Node does, a socket's lookup is used", () => {
  const script = `
    import dgram from 'node:dgram';
    import { guardEgress } from ${JSON.stringify(EGRESS)};
    guardEgress({ log() {} });
    const out = {};
    process.on('uncaughtException', (e) => { out.uncaught = e.code; });
    const server = dgram.createSocket('udp4');
    const got = [];
    server.on('message', (m) => got.push(String(m)));
    await new Promise((r) => server.bind(0, '127.0.0.1', r));
    const port = server.address().port;
    // fire and forget, then close (statsd): no uncaught exception
    const a = dgram.createSocket('udp4');
    a.send('x', port, 'localhost');
    a.close();
    // a bad port is thrown at once, as Node does
    const b = dgram.createSocket('udp4');
    try { b.send('x', 70000, 'localhost'); out.badPort = 'not thrown'; } catch (e) { out.badPort = e.code; }
    b.close();
    // a connected socket: (msg, offset, length, cb) is Node's form, not a port and an address
    const c = dgram.createSocket('udp4');
    await new Promise((r) => c.connect(port, '127.0.0.1', r));
    out.connectedOffsets = await new Promise((r) => c.send(Buffer.from('xyz'), 0, 3, (e) => r(e ? e.code : 'sent')));
    c.close();
    // the socket's own lookup resolves its names
    const asked = [];
    const d = dgram.createSocket({ type: 'udp4', lookup: (h, f, cb) => { asked.push(h); cb(null, '127.0.0.1', 4); } });
    out.customLookup = await new Promise((r) => d.send('l', port, 'statsd.service.internal', (e) => r(e ? e.code : 'sent')));
    out.asked = asked;
    d.close();
    await new Promise((r) => setTimeout(r, 150));
    out.received = got.sort();
    console.log(JSON.stringify(out));
    process.exit(0);
  `;
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', script], { encoding: 'utf8', timeout: 20_000 });
  const out = JSON.parse(r.stdout.trim().split('\n').pop() || JSON.stringify({ stderr: r.stderr }));
  assert.equal(out.uncaught, undefined, JSON.stringify(out));
  assert.equal(out.badPort, 'ERR_SOCKET_BAD_PORT');
  assert.equal(out.connectedOffsets, 'sent');
  assert.equal(out.customLookup, 'sent');
  assert.ok(out.asked.includes('statsd.service.internal'), JSON.stringify(out.asked));
  assert.ok(out.received.includes('xyz') && out.received.includes('l'), JSON.stringify(out.received));
});

test('[egress] UDP over IPv6: Node gives such a socket\'s handle functions of its own, and they are guarded as well', () => {
  const script = `
    import dgram from 'node:dgram';
    import { guardEgress } from ${JSON.stringify(EGRESS)};
    guardEgress({ log() {} });
    const sock = dgram.createSocket('udp6');
    const handle = sock[Object.getOwnPropertySymbols(sock).find((s) => sock[s]?.handle)].handle;
    const out = { metadata: await new Promise((r) => sock.send('a', 80, 'fd00:ec2::254', (e) => r(e?.code))) };
    // past the socket: refused before anything leaves (the request it would be sent with is never used)
    out.handle = [handle.send({}, [Buffer.from('a')], 1, 80, 'fd00:ec2::254', false), handle.connect('fd00:ec2::254', 80)].every((r) => r < 0);
    console.log(JSON.stringify(out));
    process.exit(0);
  `;
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', script], { encoding: 'utf8', timeout: 20_000 });
  assert.deepEqual(JSON.parse(r.stdout || JSON.stringify({ stderr: r.stderr })), { metadata: 'ERR_LOOTLESS_EGRESS', handle: true });
});
