// A handler that waits before its broker call (longer than the capability's default lifetime).
export default {
  async slow({ broker, body }) {
    await new Promise((r) => setTimeout(r, body.waitMs));
    try {
      return { ok: await broker.call('notes.count', {}) };
    } catch (e) {
      return { brokerError: e.message, status: e.status };
    }
  },
};
