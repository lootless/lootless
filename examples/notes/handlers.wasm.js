// Request handlers for the notes example. They run in the wasm tier: a fresh QuickJS runtime per request, with no
// Node APIs, files, network, or secrets inside. The only way out is ctx.broker.call(), and the app attaches the
// signed-in user's capability to each call, so these handlers can only ever reach that user's notes.
//
// This file is read as text and evaluated inside the sandbox; Node never imports it. It must define `handlers`.
const handlers = {
  listNotes: (ctx) => ctx.broker.call('notes.list'),
  createNote: (ctx) => ctx.broker.call('notes.create', { title: ctx.body.title, body: ctx.body.body }),
  deleteNote: (ctx) => ctx.broker.call('notes.delete', { id: ctx.params.id }),
};
