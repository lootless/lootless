// Cells that were ended and are still there: which of them a native call holds, and which are only on a slow machine.
// Apart from the shard, so that its rules can be tested with a clock of their own.

/** A cell that was ended and is still there after this long is held by one native call (pbkdf2Sync), which nothing interrupts. */
export const STUCK_MS = 3_000;
/** Cells of several users that are late together, or a slow thread pool, say that no call of this cell holds it: it has this long. */
const STUCK_TOGETHER_MS = 15_000;
/** From here on the end of a cell is late: it takes some 10 ms, and 250 on a machine whose processors are all busy. */
const LATE_MS = 1_000;
/** One user has at most this many threads that go on after their cells were ended; then no new cell until one is gone. */
const MAX_HELD = 2;
/** Ends of cells that may be held. The others had nothing to do when they were ended, as far as the shard knew. */
const BAD = new Set(['flood', 'timeout', 'external_memory', 'unresponsive']);
/**
 * A cell that had answered can take its thread before its end arrives (a fresh sandbox is ended after each request).
 * It is not known to be held before it is late, but this many that take longer than usual are not waited for.
 */
const SLOW_MS = 250;
const MAX_SLOW = 4;

/** All calls of a transformer have the same user. Each is for data of its own, and a session of its own. */
const ownerOf = (session, user) => (session.startsWith('transform:') ? session : user);

/** A small job given to the thread pool that all cells share comes back in no time, unless the pool is held. */
const POOL_MS = 5_000;
/** From here on the pool is slow. A cell that has a job in it cannot end before that job had its turn. */
const POOL_SLOW_MS = 500;

const clock = () => performance.now();
const after = (fn, ms) => setTimeout(fn, ms).unref();

/**
 * report(session, more): a cell is held; more: others are late and not judged yet. judged(): now all of them are.
 * poolSlow(): whether the thread pool that all cells share is slow.
 */
export function createEndingCells({ report, judged, poolSlow, now = clock, later = after }) {
  /** cell → { session, owner, at, bad } */
  const ending = new Map();
  /** owner → when a cell of theirs that was late was gone. */
  const lately = new Map();
  /** Owners of whom a cell was reported. The shard ends after the first report, so they are few. */
  const known = new Set();

  /**
   * Whether the ends of other users' cells are late too, as many users as this one has such cells. Users, not sessions:
   * a fresh sandbox has a session of its own for every request.
   */
  function lateTogether({ owner }) {
    const time = now();
    const others = new Set();
    let own = 0;
    for (const [who, at] of lately) if (who !== owner && time - at < STUCK_MS) others.add(who);
    for (const end of ending.values()) {
      if (time - end.at < LATE_MS) continue;
      if (end.owner === owner) own++;
      else others.add(end.owner);
    }
    return others.size > 0 && others.size >= own;
  }

  /** The app ends the shard after a report, but not before it is known of the other late cells whether they are held too. */
  function othersLate() {
    const time = now();
    for (const { at } of ending.values()) if (time - at >= LATE_MS) return true;
    return false;
  }

  function look(cell) {
    // this thread may have been busy itself: then the news that it is gone is read first
    later(() => {
      const end = ending.get(cell);
      if (!end) return;
      if (now() - end.at < STUCK_TOGETHER_MS && !known.has(end.owner) && (poolSlow() || lateTogether(end))) return look(cell);
      ending.delete(cell);
      known.add(end.owner);
      report(end.session, othersLate());
    }, 200);
  }

  return {
    cells: () => ending.keys(),
    get size() { return ending.size; },
    add(cell, session, user, reason) {
      ending.set(cell, { session, owner: ownerOf(session, user), at: now(), bad: BAD.has(reason) });
      later(() => look(cell), STUCK_MS);
    },
    gone(cell) {
      const end = ending.get(cell);
      if (!end) return;
      ending.delete(cell);
      const time = now();
      if (time - end.at >= LATE_MS) {
        for (const [who, at] of lately) if (time - at >= STUCK_MS) lately.delete(who);
        lately.set(end.owner, time);
      }
      if (known.size > 0 && !othersLate()) judged();
    },
    /** Whether a user's ended cells still hold as many threads as one user may. */
    holdsThreads(session, user) {
      const owner = ownerOf(session, user);
      const time = now();
      let held = 0;
      let slow = 0;
      for (const end of ending.values()) {
        if (end.owner !== owner) continue;
        if (end.bad || time - end.at >= LATE_MS) held++;
        else if (time - end.at >= SLOW_MS) slow++;
      }
      return held >= MAX_HELD || held + slow >= MAX_SLOW;
    },
  };
}

/** job(done): gives the pool a small job. held(): one did not come back. look() is to be called about twice a second. */
export function createPoolWatch({ job, held, now = clock, later = after }) {
  let asked = 0; // when the pool was given its job
  let slowAt = -Infinity; // when it last took long over one
  return {
    look() {
      if (asked === 0) {
        asked = now();
        job(() => {
          if (now() - asked > POOL_SLOW_MS) slowAt = now();
          asked = 0;
        });
      } else if (now() - asked > POOL_MS) {
        // this thread may have been busy itself: the answer, if there is one, is read first
        const since = asked;
        later(() => { if (asked === since) held(); }, 200);
      }
    },
    slow: () => now() - slowAt < STUCK_MS || (asked !== 0 && now() - asked > POOL_SLOW_MS),
  };
}
