// Which ended cells are held by a native call, and which are only on a slow machine: the rules, with a clock of their own.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createEndingCells, createPoolWatch } from '../src/isolation/ending-cells.js';

function setup() {
  let time = 0;
  let timers = [];
  const reports = [];
  const state = { slow: false, judged: 0 };
  const ending = createEndingCells({
    report: (session, more) => reports.push({ session, at: time, more }),
    judged: () => { state.judged++; },
    poolSlow: () => state.slow,
    now: () => time,
    later: (fn, ms) => { timers.push({ fn, at: time + ms }); },
  });
  const until = (to) => {
    for (;;) {
      const next = timers.filter((t) => t.at <= to).sort((a, b) => a.at - b.at)[0];
      if (!next) break;
      timers = timers.filter((t) => t !== next);
      time = next.at;
      next.fn();
    }
    time = to;
  };
  /** A cell that is ended now. */
  const end = (user, session = user, reason = 'timeout') => {
    const cell = {};
    ending.add(cell, session, user, reason);
    return cell;
  };
  return { ending, reports, state, until, end, sessions: () => reports.map((r) => r.session) };
}

test('a cell late to end alone is held; one that is gone in time is not', () => {
  const { ending, reports, until, end } = setup();
  end('a');
  const b = end('b');
  until(900);
  ending.gone(b); // not late: says nothing about the machine
  until(3_100);
  assert.deepEqual(reports, []);
  until(3_300);
  assert.deepEqual(reports, [{ session: 'a', at: 3_200, more: false }]);
  assert.equal(ending.size, 0);
});

test('cells of several users late together are given longer, and no more than 15 seconds', () => {
  const { ending, reports, until, end, state } = setup();
  const cells = ['a', 'b', 'c'].map((user) => end(user));
  until(6_000);
  ending.gone(cells[0]);
  until(7_000);
  ending.gone(cells[1]);
  until(8_500); // two that were late are gone, a short time ago
  assert.deepEqual(reports, []);
  ending.gone(cells[2]);
  until(30_000);
  assert.deepEqual(reports, []);
  assert.equal(state.judged, 0);

  end('a');
  end('b');
  until(44_900);
  assert.deepEqual(reports, []);
  until(46_000);
  assert.deepEqual(reports.map((r) => [r.session, r.more]), [['a', true], ['b', false]]);
});

test('others who were late a while ago say nothing about now', () => {
  const { ending, reports, until, end } = setup();
  const b = end('b');
  end('a');
  until(3_500);
  ending.gone(b);
  until(6_400);
  assert.deepEqual(reports, []);
  until(6_800);
  assert.deepEqual(reports.map((r) => r.session), ['a']);
});

test('several cells of one user are not several users', () => {
  const { sessions, until, end } = setup();
  end('a', 'fresh:1');
  end('a', 'fresh:2');
  until(3_300);
  assert.deepEqual(sessions(), ['fresh:1', 'fresh:2']);
});

test('as many other users must be late as the user has late cells', () => {
  const { sessions, until, end } = setup();
  end('a', 'fresh:1');
  end('a', 'fresh:2');
  end('b');
  until(3_300);
  assert.deepEqual(sessions(), ['fresh:1', 'fresh:2', 'b']);
  const two = setup();
  two.end('a', 'fresh:1');
  two.end('a', 'fresh:2');
  two.end('b');
  two.end('c');
  two.until(10_000);
  assert.deepEqual(two.sessions(), []);
});

test('calls of a transformer have one user, and are told apart by their sessions', () => {
  const { ending, reports, until, end } = setup();
  const cells = [1, 2, 3, 4, 5].map((i) => end('transform', `transform:${i}`));
  assert.equal(ending.holdsThreads('transform:6', 'transform'), false);
  until(6_000);
  assert.deepEqual(reports, []);
  assert.equal(ending.holdsThreads('transform:6', 'transform'), false);
  for (const cell of cells) ending.gone(cell);
  until(30_000);
  assert.deepEqual(reports, []);
});

test('a slow thread pool gives a cell longer, and no more than 15 seconds', () => {
  const { reports, state, until, end } = setup();
  state.slow = true;
  end('a');
  until(14_900);
  assert.deepEqual(reports, []);
  until(15_300);
  assert.equal(reports.length, 1);
  end('b');
  until(20_000);
  state.slow = false;
  until(20_300);
  assert.equal(reports.length, 2);
});

test('the app hears when the last late cell is judged', () => {
  const { ending, reports, state, until, end } = setup();
  end('a');
  until(2_100);
  const b = end('b');
  until(3_300);
  assert.deepEqual(reports, [], 'b is late too by then');
  const c = end('c', 'c', 'released');
  until(15_300);
  assert.equal(reports[0].session, 'a');
  assert.equal(reports[0].more, true);
  assert.equal(state.judged, 0);
  ending.gone(b);
  assert.equal(state.judged, 0, 'c is late still');
  ending.gone(c);
  assert.equal(state.judged, 1);
});

test('a user whose ended cells hold two threads gets no new one until one is gone', () => {
  const { ending, until, end } = setup();
  const first = end('a');
  assert.equal(ending.holdsThreads('a', 'a'), false);
  end('a', 'fresh:1', 'flood');
  assert.equal(ending.holdsThreads('fresh:2', 'a'), true);
  assert.equal(ending.holdsThreads('b', 'b'), false);
  ending.gone(first);
  assert.equal(ending.holdsThreads('fresh:2', 'a'), false);
  until(500);
  assert.equal(ending.holdsThreads('fresh:2', 'a'), false);
});

test('cells that had answered count when they are late, and four when they are slow', () => {
  const { ending, until, end } = setup();
  const holds = () => ending.holdsThreads('fresh:x', 'a');
  for (let i = 0; i < 3; i++) end('a', `fresh:${i}`, 'released');
  until(300);
  assert.equal(holds(), false);
  for (let i = 3; i < 40; i++) end('a', `fresh:${i}`, 'released');
  assert.equal(holds(), false, 'many that end at the same time are no sign');
  until(560);
  assert.equal(holds(), true);
  const two = setup();
  two.end('a', 'fresh:0', 'released');
  two.end('a', 'fresh:1', 'released');
  two.until(990);
  assert.equal(two.ending.holdsThreads('fresh:x', 'a'), false);
  two.until(1_010);
  assert.equal(two.ending.holdsThreads('fresh:x', 'a'), true);
});

test('the pool is slow while a job is out for long and a short time after, and held after five seconds', () => {
  let time = 1;
  let done;
  let held = 0;
  const checks = [];
  const pool = createPoolWatch({ job: (fn) => { done = fn; }, held: () => { held++; }, now: () => time, later: (fn) => checks.push(fn) });
  pool.look();
  time += 100;
  done();
  assert.equal(pool.slow(), false);
  pool.look();
  time += 600;
  assert.equal(pool.slow(), true, 'it is still out');
  done();
  time += 2_900;
  assert.equal(pool.slow(), true, 'one took long');
  time += 200;
  assert.equal(pool.slow(), false);

  pool.look();
  time += 4_900;
  pool.look();
  assert.equal(checks.length, 0);
  time += 200;
  pool.look();
  done(); // read while this thread catches up
  checks.shift()();
  assert.equal(held, 0);
  pool.look();
  time += 5_100;
  pool.look();
  checks.shift()();
  assert.equal(held, 1);
});
