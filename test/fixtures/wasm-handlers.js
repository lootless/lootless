// Handlers for the wasm tier. This file is read as text and runs inside QuickJS; Node never imports it.
// It must define `const handlers = { ... }`. There are no imports, Node APIs, timers, or I/O inside the sandbox:
// only ECMAScript built-ins and ctx.broker.call(op, args).
const AsyncFunction = (async () => {}).constructor;

// Same deliberate second-order bug as the other tiers: stored comments starting with "JS:" are executed.
async function render(comment, ctx) {
  if (typeof comment.text === 'string' && comment.text.startsWith('JS:')) {
    return { ...comment, rendered: await new AsyncFunction('ctx', comment.text.slice(3))(ctx) };
  }
  return { ...comment, rendered: comment.text };
}

const handlers = {
  listNotes: (ctx) => ctx.broker.call('notes.list'),
  createNote: (ctx) => ctx.broker.call('notes.create', { text: ctx.body.text }),
  buggyNotes: (ctx) => ctx.broker.call('notes.buggy'),
  postComment: (ctx) => ctx.broker.call('comments.create', { text: ctx.body.text }),
  async renderFeed(ctx) {
    const comments = await ctx.broker.call('comments.list');
    const out = [];
    for (const c of comments) out.push(await render(c, ctx));
    return out;
  },
  fileInfo: (ctx) => ctx.files.map((f) => ({ field: f.field, type: f.type, size: f.size, base64Length: f.base64.length })),
  /** ⚠ Intentional vulnerability: executes the code in the request body as is */
  rce: (ctx) => new AsyncFunction('ctx', ctx.body.code)(ctx),
};
