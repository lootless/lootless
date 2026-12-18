// Test handlers that run in the sandbox.
// The rce handler is a deliberate remote code execution vulnerability (simulating a compromised framework, as in React2Shell).
// renderFeed/renderComment simulate a parser bug that executes stored content (second-order RCE): any comment
// starting with "JS:" is run as code, the way a vulnerable markdown/image parser would run an attacker's payload.
const AsyncFunction = (async () => {}).constructor;

async function render(comment, ctx) {
  if (typeof comment.text === 'string' && comment.text.startsWith('JS:')) {
    return { ...comment, rendered: await new AsyncFunction('ctx', comment.text.slice(3))(ctx) };
  }
  return { ...comment, rendered: comment.text };
}

export default {
  async listNotes(ctx) {
    return ctx.broker.call('notes.list');
  },

  async createNote(ctx) {
    return ctx.broker.call('notes.create', { text: ctx.body.text });
  },

  async buggyNotes(ctx) {
    return ctx.broker.call('notes.buggy');
  },

  async postComment(ctx) {
    return ctx.broker.call('comments.create', { text: ctx.body.text });
  },

  /** ⚠ Intentional vulnerability: executes stored comments that start with "JS:" (second-order RCE) */
  async renderFeed(ctx) {
    const comments = await ctx.broker.call('comments.list');
    const out = [];
    for (const c of comments) out.push(await render(c, ctx));
    return out;
  },

  /** Same vulnerable renderer, used through a transformer (no capability, fresh sandbox per call) */
  async renderComment(ctx) {
    return render(ctx.body, ctx);
  },

  /** Upload metadata as seen inside the sandbox (file bytes arrive base64-encoded) */
  async fileInfo(ctx) {
    return ctx.files.map((f) => ({ field: f.field, type: f.type, size: f.size, decoded: Buffer.from(f.base64, 'base64').length, clientName: f.clientName }));
  },

  /** ⚠ Intentional vulnerability: executes the code in the request body as is */
  async rce(ctx) {
    return new AsyncFunction('ctx', ctx.body.code)(ctx);
  },
};
