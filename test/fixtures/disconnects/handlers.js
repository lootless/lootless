export default {
  quick: () => new Promise((r) => setTimeout(() => r({ ok: true }), 10)),
};
