// Transformer handlers for test/transformer.test.js: a tiny renderer, and payloads that try to outlive their call.
const escape = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
let previous = null;

const handlers = {
  renderMarkdown: async (ctx) => String(ctx.body).split('\n\n').map((p) => `<p>${escape(p).replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>')}</p>`).join(''),
  // a parser that keeps what it saw: the next call must not see it
  remember: async (ctx) => {
    const seen = previous;
    previous = ctx.body;
    globalThis.stash = ctx.body;
    return { seen, stash: globalThis.stashBefore ?? null };
  },
  pollute: async (ctx) => {
    Object.prototype.injected = ctx.body;
    return 'polluted';
  },
  check: async () => ({ injected: ({}).injected ?? null, stash: globalThis.stash ?? null }),
  callBroker: async (ctx) => {
    try {
      return { result: await ctx.broker.call('notes.list', {}) };
    } catch (e) {
      return { refused: e.message };
    }
  },
  spin: async (ctx) => {
    if (ctx.body === 'bomb') for (;;) {}
    return 'ok';
  },
  echo: async (ctx) => ctx.body,
  flood: async () => {
    for (let i = 0; i < 200; i++) console.log('x'.repeat(900));
    return 'flooded';
  },
  fail: async () => {
    throw new Error('IMPORTANT failure');
  },
  protoOut: async () => JSON.parse('{"__proto__": {"isAdmin": true}, "html": "<p>ok</p>"}'),
};
