// Test handlers that run in the sandbox.
// The rce handler is a deliberate remote code execution vulnerability (simulating a compromised framework, as in React2Shell).
const AsyncFunction = (async () => {}).constructor;

export default {
  async listNotes(ctx) {
    return ctx.broker.call('notes.list');
  },

  async createNote(ctx) {
    return ctx.broker.call('notes.create', { text: ctx.body.text });
  },

  /** ⚠ Intentional vulnerability: executes the code in the request body as is */
  async rce(ctx) {
    return new AsyncFunction('ctx', ctx.body.code)(ctx);
  },
};
