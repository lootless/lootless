// What to change when Lootless refuses something at run time: the fix and the docs section, appended to the
// refusal's message. Used by src/preload.js before any app code runs, so formatting uses template literals only (no
// String.prototype methods, which app code could replace).

const DOCS = 'https://github.com/lootless/lootless/blob/main/docs/';

/** Docs sections a refusal points to (test/hints.test.js checks that each is a heading of the file it names). */
export const SEE = Object.freeze({
  lockdown: `${DOCS}LOCKDOWN.md#lockdown-refuse-the-usual-steps-from-a-bug-to-code-execution`,
  policy: `${DOCS}LOCKDOWN.md#the-policy-file-lootlesspolicyjson`,
  codegen: `${DOCS}LOCKDOWN.md#code-generation-for-named-packages-lootlesscodegenlock`,
  node: `${DOCS}LOCKDOWN.md#the-node-version-nodeadvisories`,
  gate: `${DOCS}LOCKDOWN.md#requests-checked-before-the-app-gate`,
  templates: `${DOCS}LOCKDOWN.md#templates-compiled-at-run-time-createtemplates`,
  schemas: `https://github.com/lootless/lootless#schemas-s`,
  inProcess: `${DOCS}LOCKDOWN.md#in-the-process-applisten`,
  egress: `${DOCS}EGRESS.md#egress-where-the-app-may-connect`,
  isolation: `${DOCS}ISOLATION.md#isolation-experimental-limit-what-a-breach-can-reach`,
});

/** Continuation indent for a fix of several lines: write `${FIX_LINE}or ...` between alternatives. */
export const FIX_LINE = '\n       ';

/** A refusal message with what to change and where to read more. */
export const withHint = (message, fix, see) => `${message}${fix ? `\n  fix: ${fix}` : ''}${see ? `\n  see: ${see}` : ''}`;

/** The package a file of node_modules belongs to ('@scope/name' or 'name'), or null. */
export function packageFromPath(file) {
  const parts = String(file).split(/[\\/]/);
  const at = parts.lastIndexOf('node_modules');
  if (at === -1 || at + 2 >= parts.length) return null;
  return parts[at + 1].startsWith('@') ? (at + 3 < parts.length ? `${parts[at + 1]}/${parts[at + 2]}` : null) : parts[at + 1];
}
