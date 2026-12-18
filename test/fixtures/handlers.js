// 샌드박스에서 실행되는 테스트용 핸들러.
// rce 핸들러는 일부러 넣은 원격 코드 실행 취약점이다 (React2Shell처럼 프레임워크가 뚫린 상황을 흉내).
const AsyncFunction = (async () => {}).constructor;

export default {
  async listNotes(ctx) {
    return ctx.broker.call('notes.list');
  },

  async createNote(ctx) {
    return ctx.broker.call('notes.create', { text: ctx.body.text });
  },

  /** ⚠ 의도적 취약점: 요청 본문의 코드를 그대로 실행 */
  async rce(ctx) {
    return new AsyncFunction('ctx', ctx.body.code)(ctx);
  },
};
