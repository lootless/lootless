import { test } from 'node:test';
import assert from 'node:assert/strict';
import { s, validate, ValidationError, sql } from '../src/index.js';

const user = s.object({ name: s.string({ max: 10 }), age: s.int({ min: 0 }).optional(), role: s.enum(['user', 'admin']).default('user') });

test('valid input', () => {
  assert.deepEqual(validate(user, { name: ' kim ', age: 3 }), { name: 'kim', age: 3, role: 'user' });
});

test('unknown fields are rejected (prevents mass assignment)', () => {
  assert.throws(() => validate(user, { name: 'a', isAdmin: true }), (e) => e instanceof ValidationError && e.issues[0].message === 'unknown field');
});

test('length/type/required checks, errors do not include input values', () => {
  try {
    validate(user, { name: 'x'.repeat(11) + '<secret>', age: 'abc' });
    assert.fail();
  } catch (e) {
    assert.equal(e.issues.length, 2);
    assert.ok(!JSON.stringify(e.issues).includes('secret'));
  }
  assert.throws(() => validate(user, {}), ValidationError);
  assert.throws(() => validate(s.string(), 'a\0b'), ValidationError);
});

test('default max string length is 1000', () => {
  assert.throws(() => validate(s.string(), 'a'.repeat(1001)), ValidationError);
});

test('query coercion and duplicate parameter rejection', () => {
  assert.deepEqual(validate({ page: s.int(), on: s.boolean() }, { page: '2', on: 'true' }, { coerce: true }), { page: 2, on: true });
  assert.throws(() => validate({ id: s.string() }, { id: ['1', '2'] }, { coerce: true }), /Invalid/);
  assert.deepEqual(validate({ tag: s.array(s.string()) }, { tag: 'a' }, { coerce: true }), { tag: ['a'] });
});

test('sql: values are always bound as parameters', () => {
  const evil = "1; DROP TABLE users; --";
  const q = sql`SELECT * FROM ${sql.ident('users')} WHERE id = ${evil} AND role IN ${sql.in(['a', 'b'])}`;
  assert.equal(q.text, 'SELECT * FROM "users" WHERE id = $1 AND role IN ($2, $3)');
  assert.equal(q.mysql, 'SELECT * FROM `users` WHERE id = ? AND role IN (?, ?)');
  assert.deepEqual(q.values, [evil, 'a', 'b']);
});

test('sql: nested fragments merged, dangerous identifiers/plain calls rejected', () => {
  const where = sql`age > ${18}`;
  const q = sql`SELECT 1 WHERE name = ${'a'} AND ${where}`;
  assert.equal(q.text, 'SELECT 1 WHERE name = $1 AND age > $2');
  assert.deepEqual(q.values, ['a', 18]);
  assert.throws(() => sql.ident('users; DROP'), /invalid identifier/);
  assert.throws(() => sql('SELECT ' + 'x'), /tagged template/);
});

// Regression: sql.ident() always used double quotes, which MySQL (default sql_mode, no ANSI_QUOTES) reads as a string
// literal: ORDER BY "title" sorted by a constant and the sort was silently ignored.
test('sql.ident is quoted for the dialect the query is rendered for', async () => {
  const q = sql`SELECT ${sql.ident('n.title')} FROM ${sql.ident('notes')} n WHERE owner = ${'u1'} ORDER BY ${sql.ident('title', ['title'])} DESC`;
  assert.equal(q.text, 'SELECT "n"."title" FROM "notes" n WHERE owner = $1 ORDER BY "title" DESC');
  assert.equal(q.mysql, 'SELECT `n`.`title` FROM `notes` n WHERE owner = ? ORDER BY `title` DESC');
  assert.deepEqual(q.values, ['u1']);
  // nested fragments keep their identifiers
  const inner = sql`ORDER BY ${sql.ident('created_at')}`;
  assert.equal(sql`SELECT 1 ${inner}`.mysql, 'SELECT 1 ORDER BY `created_at`');
  // the marker cannot be forged from template text or values
  const v = sql`SELECT ${'\u0000x:title\u0000'}`;
  assert.equal(v.mysql, 'SELECT ?');

  // SQLite runs the .mysql form (? placeholders, backticks) and really sorts
  const { DatabaseSync } = await import('node:sqlite');
  const db = new DatabaseSync(':memory:');
  db.exec('CREATE TABLE notes (title TEXT)');
  for (const t of ['b', 'c', 'a']) db.prepare('INSERT INTO notes VALUES (?)').run(t);
  const sorted = sql`SELECT title FROM ${sql.ident('notes')} ORDER BY ${sql.ident('title')}`;
  assert.deepEqual(db.prepare(sorted.mysql).all().map((r) => r.title), ['a', 'b', 'c']);
});

test('sql: chunks and JSON never expose the identifier marker', () => {
  const q = sql`SELECT ${sql.ident('title')} FROM t WHERE a = ${1}`;
  assert.deepEqual(q.chunks, ['SELECT "title" FROM t WHERE a = ', '']);
  assert.doesNotMatch(JSON.stringify(q) + q.chunks.join(''), /\u0000/);
});
