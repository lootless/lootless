// One egress destination as written in egress.allow or the policy's allow.egress: "api.example.com", "*.example.com",
// "db.internal:5432", "10.0.0.5", "10.0.0.0/8:5432", "[::1]:6379". Shared by src/egress.js and src/policy.js; node:net
// is taken when an entry is parsed, so that loading a policy without egress costs nothing at startup.

/**
 * { host } ({ wildcard, name, port }) or { range } ({ list: net.BlockList, port, exact }) for one entry. Throws an
 * Error whose message says what is wrong, without a prefix (the caller names where the entry is).
 */
export function parseEgressEntry(raw) {
  const net = process.getBuiltinModule('node:net');
  if (typeof raw !== 'string' || !raw.trim()) throw new Error('must be a host name, IP, or CIDR range, such as "api.example.com:443"');
  const family = (ip) => (net.isIPv6(ip) ? 'ipv6' : 'ipv4');
  let entry = raw.trim().toLowerCase();
  let port = null;
  const bracket = /^\[([^\]]+)\](?::(\d+))?$/.exec(entry);
  if (bracket) {
    entry = bracket[1];
    port = bracket[2] ? Number(bracket[2]) : null;
  } else if (!net.isIPv6(entry.split('/')[0])) {
    const m = /^(.*):(\d+)$/.exec(entry);
    if (m) {
      entry = m[1];
      port = Number(m[2]);
    }
  }
  if (port !== null && !(port >= 1 && port <= 65535)) throw new Error(`bad port in ${JSON.stringify(raw)}`);
  const [base, bits] = entry.split('/');
  if (net.isIP(base)) {
    const list = new net.BlockList();
    if (bits !== undefined && !/^\d{1,3}$/.test(bits)) throw new Error(`bad prefix in ${JSON.stringify(raw)}`);
    const prefix = bits === undefined ? null : Number(bits);
    if (prefix === null) list.addAddress(base, family(base));
    else if (Number.isInteger(prefix) && prefix >= 0 && prefix <= (net.isIPv6(base) ? 128 : 32)) list.addSubnet(base, prefix, family(base));
    else throw new Error(`bad prefix in ${JSON.stringify(raw)}`);
    // only an exact address may override the metadata rule: a wide range (0.0.0.0/0, ::/0) must not open it by accident
    const exact = prefix === null || prefix === (net.isIPv6(base) ? 128 : 32);
    return { range: { list, port, exact } };
  }
  if (/^(\*\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/.test(entry) && bits === undefined) {
    return { host: { wildcard: entry.startsWith('*.'), name: entry.replace(/^\*\./, ''), port } };
  }
  throw new Error(`${JSON.stringify(raw)} is not a host name, IP, or CIDR range`);
}
