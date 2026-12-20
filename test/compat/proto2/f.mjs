const f = (await import('fastify')).default();
f.get('/', async () => ({ a: 1 }));
try { await f.ready(); console.log((await f.inject('/')).body); } catch (e) { console.log(e.stack.split('\n').slice(0, 6).join('\n')); }
