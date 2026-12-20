// The README's "Running what users write" examples: a script a user wrote, run inside the wasm sandbox.
// lootless-ignore eval: QuickJS's eval, inside the wasm sandbox
const compile = (params, source) => (0, eval)(`(function (${params}) {"use strict";\n${source}\n})`);

const handlers = {
  // a transformer: the script gets its input and nothing else
  runScript: (ctx) => JSON.stringify(compile('input', ctx.body.script)(ctx.body.input)),
  // a plugin: its source comes from the app (a broker op), and its API is the ops the route grants
  runPlugin: async (ctx) => {
    const { source } = await ctx.broker.call('plugins.source', { name: ctx.body.plugin });
    return compile('api, input', source)({ notes: () => ctx.broker.call('notes.list') }, ctx.body.input);
  },
};
