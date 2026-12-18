import { test } from 'node:test';
import assert from 'node:assert/strict';
import { s, validate, ValidationError, sql } from '../src/index.js';

const user = s.object({ name: s.string({ max: 10 }), age: s.int({ min: 0 }).optional(), role: s.enum(['user', 'admin']).default('user') });

test('정상 입력', () => {
  assert.deepEqual(validate(user, { name: ' kim ', age: 3 }), { name: 'kim', age: 3, role: 'user' });
});

test('알 수 없는 필드는 거부 (mass assignment 방지)', () => {
  assert.throws(() => validate(user, { name: 'a', isAdmin: true }), (e) => e instanceof ValidationError && e.issues[0].message === 'unknown field');
});

test('길이/타입/필수 검증, 에러에 입력값 미포함', () => {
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

test('문자열 기본 최대 길이 1000', () => {
  assert.throws(() => validate(s.string(), 'a'.repeat(1001)), ValidationError);
});

test('쿼리 강제 변환과 중복 파라미터 거부', () => {
  assert.deepEqual(validate({ page: s.int(), on: s.boolean() }, { page: '2', on: 'true' }, { coerce: true }), { page: 2, on: true });
  assert.throws(() => validate({ id: s.string() }, { id: ['1', '2'] }, { coerce: true }), /Invalid/);
  assert.deepEqual(validate({ tag: s.array(s.string()) }, { tag: 'a' }, { coerce: true }), { tag: ['a'] });
});

test('sql: 값은 항상 파라미터로 바인딩된다', () => {
  const evil = "1; DROP TABLE users; --";
  const q = sql`SELECT * FROM ${sql.ident('users')} WHERE id = ${evil} AND role IN ${sql.in(['a', 'b'])}`;
  assert.equal(q.text, 'SELECT * FROM "users" WHERE id = $1 AND role IN ($2, $3)');
  assert.equal(q.mysql, 'SELECT * FROM "users" WHERE id = ? AND role IN (?, ?)');
  assert.deepEqual(q.values, [evil, 'a', 'b']);
});

test('sql: 중첩 조각 병합, 위험한 식별자/일반 호출 거부', () => {
  const where = sql`age > ${18}`;
  const q = sql`SELECT 1 WHERE name = ${'a'} AND ${where}`;
  assert.equal(q.text, 'SELECT 1 WHERE name = $1 AND age > $2');
  assert.deepEqual(q.values, ['a', 18]);
  assert.throws(() => sql.ident('users; DROP'), /invalid identifier/);
  assert.throws(() => sql('SELECT ' + 'x'), /tagged template/);
});
