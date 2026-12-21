// asks for an op whose result is not JSON, and for one whose result is
export default {
  bad: (ctx) => ctx.broker.call('x.big').then(() => 'answered', () => 'failed'),
  returnsBig: () => ({ n: 10n }),
  passesBig: (ctx) => ctx.broker.call('x.ok', { a: 10n }).then(() => 'answered', () => 'failed'),
  slow: () => new Promise((r) => setTimeout(() => r('done'), 500)),
  good: (ctx) => ctx.broker.call('x.ok'),
};
