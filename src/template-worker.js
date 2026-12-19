// The thread behind createTemplates() (src/templates.js): sealed realms (src/sealed-realm.js) holding the engine, one
// for the views folder and one per template given as a string, most recently used kept. Messages in and out are
// strings; the app's objects never reach this thread, and this thread's never reach the realms.
import { parentPort, workerData } from 'node:worker_threads';
import { hash } from 'node:crypto';
import { sealedRealm } from './sealed-realm.js';

const { projectRoot, engine, views, maxStrings } = workerData;
let viewsRealm = null;
const strings = new Map(); // hash of a template source → its realm (insertion order: least recently used first)

function realmFor(kind, target) {
  if (kind === 'file') {
    viewsRealm ??= sealedRealm({ projectRoot, engine, views });
    return viewsRealm;
  }
  // a template from a string gets a realm of its own: what one template does there, no other template sees
  const key = hash('sha256', target, 'hex');
  let realm = strings.get(key);
  if (realm) strings.delete(key);
  else realm = sealedRealm({ projectRoot, engine });
  strings.set(key, realm);
  if (strings.size > maxStrings) strings.delete(strings.keys().next().value);
  return realm;
}

parentPort.on('message', ({ id, kind, target, json, options }) => {
  let reply;
  try {
    const out = realmFor(kind, target)(kind, target, json, options);
    reply = out.startsWith('\u0001') ? { id, error: out.slice(1) } : { id, html: out };
  } catch (e) {
    reply = { id, error: String(e?.message ?? e) };
  }
  parentPort.postMessage(reply);
});
// template code can queue microtasks (a rejected promise, a throwing callback): they stay in this thread, and the
// handlers here read nothing from them (their values are the realm's)
process.on('unhandledRejection', () => {});
process.on('uncaughtException', () => {});
parentPort.postMessage({ ready: true });
