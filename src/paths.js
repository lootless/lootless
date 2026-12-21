// Whether a relative path (path.relative's answer) leaves the folder it is relative to. Only ".." as a whole segment
// does: "..evil.mjs" and "..d/evil.mjs" are names inside the folder. Built-ins captured at startup: src/policy.js and
// src/worker-guard.js ask this inside module loads.
import { StringPrototypeStartsWith } from './primordials-core.js';

const { sep, isAbsolute } = process.getBuiltinModule('node:path');
const UP = `..${sep}`;

export const leaves = (rel) => rel === '..' || StringPrototypeStartsWith(rel, UP) || isAbsolute(rel);
