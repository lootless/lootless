// A TypeScript app run through tsx (node --import tsx): Lootless and a type annotation, then a request to itself.
import http from 'node:http';
import { createApp } from '../../src/index.js';

const greeting: string = 'hello from typescript';
const app = createApp({ env: 'production', secret: 'x'.repeat(48), allowedHosts: ['app.test'], logger: { info() {}, warn() {}, error() {} }, hostChecks: false });
app.get('/', { public: true }, () => ({ greeting }));
const server = await app.listen(0);
const later = await import('./ts-late.ts'); // a TypeScript module loaded after listen(), as lazy routes are
const body: string = await new Promise((resolve) => {
  http.get({ port: (server.address() as { port: number }).port, path: '/', headers: { host: 'app.test' } }, (r) => {
    let t = '';
    r.on('data', (c) => (t += c));
    r.on('end', () => resolve(t));
  });
});
server.close();
console.log(JSON.stringify({ body: JSON.parse(body), later: later.value }));
