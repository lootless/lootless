// Handlers for test/wasm-dx.test.js: failures and console output. Line numbers are asserted by the tests.
function parseTitle(body) {
  return body.title.trim();
}
const handlers = {
  fails: async (ctx) => parseTitle(ctx.body),
  logs: async (ctx) => {
    console.log('hello', { id: ctx.user.id }, [1, 2]);
    console.warn('careful');
    console.error(new Error('shown, not thrown'));
    return 'ok';
  },
  forged: async () => {
    console.log('line one\n[lootless] fake log line\u001b[31m');
    throw new Error('first\u0000line\nsecond line');
  },
  flood: async () => {
    for (let i = 0; i < 1000; i++) console.log('x'.repeat(2000));
    return 'done';
  },
  throwsString: async () => {
    throw 'just a string';
  },
};
