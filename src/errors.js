import { STATUS_CODES } from 'node:http';

/** HTTP error that is safe to expose to the client. 5xx messages are hidden by default. */
export class HttpError extends Error {
  constructor(status, message, { expose = status < 500 } = {}) {
    super(message ?? STATUS_CODES[status] ?? 'Error');
    this.status = status;
    this.expose = expose;
  }
}

const PREFIX = /^\[lootless\]\s*/;

/**
 * Every problem found in one piece of configuration (createApp options, a route, the policy file), thrown once.
 * Fixing one setting at a time and restarting to find the next is what makes strict defaults feel hostile, so the
 * checks run to the end and each problem carries a fix the developer can copy. `problems` lists { message, fix }.
 */
export class ConfigError extends Error {
  constructor(subject, problems, { named = false } = {}) {
    super(formatProblems(subject, problems, named));
    this.name = 'ConfigError';
    this.code = 'ERR_LOOTLESS_CONFIG';
    this.problems = Object.freeze(problems.map((p) => Object.freeze({ message: p.message, fix: p.fix })));
  }
}

function formatProblems(subject, problems, named) {
  const item = (p, indent) => {
    let s = p.message;
    if (p.fix) s += `\n${indent}fix: ${p.fix.split('\n').join(`\n${indent}     `)}`;
    return s;
  };
  if (problems.length === 1) return `[lootless] ${named ? `${subject}: ` : ''}${item(problems[0], '  ')}`;
  const pad = '      ';
  return `[lootless] ${subject}: ${problems.length} problems (all of them; fix them together)\n${problems
    .map((p, i) => `  ${String(i + 1).padStart(2)}. ${item(p, pad)}`)
    .join('\n')}`;
}

/**
 * Collect configuration problems instead of throwing at the first. check(fn, fix) runs a validation that throws a
 * Lootless error and records it (fix: text, or a function of the message); other errors are bugs and still throw.
 * done() throws a ConfigError if anything was recorded.
 */
export function problems(subject) {
  const list = [];
  const add = (message, fix) => {
    message = String(message).replace(PREFIX, '');
    list.push({ message, fix: (typeof fix === 'function' ? fix(message) : fix) || undefined });
  };
  return {
    add,
    get count() {
      return list.length;
    },
    check(fn, fix) {
      try {
        return { ok: true, value: fn() };
      } catch (e) {
        if (e instanceof ConfigError) list.push(...e.problems);
        else if (e instanceof Error && PREFIX.test(e.message)) add(e.message, fix);
        else throw e;
        return { ok: false, value: undefined };
      }
    },
    done() {
      if (list.length) throw new ConfigError(subject, list);
    },
  };
}

/** The known name closest to a mistyped one (case, one or two edits), as a fix hint, or undefined. */
export function didYouMean(name, known) {
  let best;
  let bestDistance = 3;
  for (const k of known) {
    const d = k.toLowerCase() === String(name).toLowerCase() ? 0 : distance(String(name), k);
    if (d < bestDistance) [best, bestDistance] = [k, d];
  }
  return best;
}

function distance(a, b) {
  if (Math.abs(a.length - b.length) > 2 || a.length > 64 || b.length > 64) return 3;
  let prev = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i++) {
    const row = [i];
    for (let j = 1; j <= b.length; j++) row[j] = Math.min(prev[j] + 1, row[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    prev = row;
  }
  return prev[b.length];
}
