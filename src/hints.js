// What to change when Lootless refuses something at run time: the fix and the README section, appended to the
// refusal's message. Used by src/preload.js before any app code runs, so formatting uses template literals only (no
// String.prototype methods, which app code could replace).

const README = 'https://github.com/lootless/lootless#';

/** README sections a refusal points to (test/hints.test.js checks that each is a heading of README.md). */
export const SEE = Object.freeze({
  lockdown: `${README}lockdown-refuse-the-usual-steps-from-a-bug-to-code-execution`,
  policy: `${README}the-policy-file-lootlesspolicyjson`,
  codegen: `${README}code-generation-for-named-packages-lootlesscodegenlock`,
  templates: `${README}templates-compiled-at-run-time-createtemplates`,
  schemas: `${README}schemas-s`,
  inProcess: `${README}in-the-process-applisten`,
  egress: `${README}egress-where-the-app-may-connect`,
  isolation: `${README}isolation-experimental-limit-what-a-breach-can-reach`,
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
