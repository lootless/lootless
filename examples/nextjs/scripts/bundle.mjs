// node scripts/bundle.mjs <folder>: what goes on the server, after `next build`. The standalone server, what Next.js
// leaves out of it (static files, public), and Lootless's policy and lock. The folder is a project of its own: it lies
// outside this one, whose root lootless-start would find otherwise.
import { cpSync, mkdirSync, readdirSync } from 'node:fs';
import path from 'node:path';

const root = path.join(import.meta.dirname, '..');
if (!process.argv[2]) throw new Error('usage: node scripts/bundle.mjs <folder>');
const to = path.resolve(process.argv[2]);
if (!path.relative(root, to).startsWith('..')) throw new Error(`${to} is inside the project: name a folder outside it`);
mkdirSync(to, { recursive: true });
if (readdirSync(to).length > 0) throw new Error(`${to} is not empty`);
cpSync(path.join(root, '.next', 'standalone'), to, { recursive: true });
cpSync(path.join(root, '.next', 'static'), path.join(to, '.next', 'static'), { recursive: true });
cpSync(path.join(root, 'public'), path.join(to, 'public'), { recursive: true });
cpSync(path.join(root, 'lootless'), to, { recursive: true });
mkdirSync(path.join(to, '.next', 'cache'), { recursive: true }); // a folder the policy lets the app write must exist
