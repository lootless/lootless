// Preloaded: packages named in ALLOW get the realm's Function in place of the global one; nobody else can load it.
import module from 'node:module';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
const ALLOW = (process.env.CODEGEN_ALLOW ?? '').split(',').filter(Boolean);
const REALM = pathToFileURL(fileURLToPath(new URL('./realm.cjs', import.meta.url))).href;
const allowed = (url) => typeof url === 'string' && url.startsWith('file:') && ALLOW.some((p) => fileURLToPath(url).split(path.sep).join('/').includes(`/node_modules/${p}/`));
module.registerHooks({
  resolve(specifier, context, next) {
    const r = next(specifier, context);
    if (r.url === REALM && context.parentURL !== undefined && !allowed(context.parentURL) && context.parentURL !== import.meta.url) throw new Error(`code generation realm refused for ${context.parentURL}`);
    return r;
  },
  load(url, context, next) {
    const r = next(url, context);
    if (!allowed(url) || r.source == null) return r;
    let src = String(r.source);
    const format = r.format ?? context.format;
    if (format === 'module') src += `\nimport { Function } from ${JSON.stringify(REALM)};\n`;
    else if (format === 'commonjs' || format === undefined) {
      const m = /^(\s*(?:(?:'use strict'|"use strict");?\s*))/.exec(src);
      const at = m ? m[1].length : 0;
      src = `${src.slice(0, at)}var Function = require(${JSON.stringify(fileURLToPath(REALM))}).Function;${src.slice(at)}`;
    } else return r;
    return { ...r, source: src };
  },
});
