import { shout } from './format.js';

export const greet = async (ctx) => ({ message: shout(ctx.body.name) });
