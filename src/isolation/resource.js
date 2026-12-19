// Declarative resources: broker.resource('notes', { db, owner: 'owner_id', columns: {...} }) defines
// notes.list / notes.get / notes.create / notes.update / notes.delete without hand-written queries.
//
// Hand-written broker queries are where authorization bugs live (a missing "AND owner = ?" is an IDOR). Here:
// - every generated query carries the owner condition, bound to the capability's user, by construction;
// - only declared columns are read or written: no SELECT * leaking a password hash, no mass assignment of the
//   owner or id (create/update accept exactly the declared columns);
// - ids are generated here (UUIDs), so a client cannot choose them;
// - encrypted columns are sealed and opened with the vault scoped to that user (field name "table.column").
// The broker's owner check still runs on every result as a second line.
import { randomUUID } from 'node:crypto';
import { Sql, checkValue } from '../sql.js';
import { s, toSchema } from '../validate.js';

const KEYS = new Set(['db', 'table', 'id', 'owner', 'columns', 'select', 'encrypted', 'ops', 'list']);
const LIST_KEYS = new Set(['limit', 'orderBy', 'desc']);
const ALL_OPS = ['list', 'get', 'create', 'update', 'delete'];
const IDENT = /^[A-Za-z_][A-Za-z0-9_]{0,62}$/;
const DIALECTS = new Set(['postgres', 'sqlite', 'mysql']);

function ident(name, what) {
  if (typeof name !== 'string' || !IDENT.test(name)) throw new TypeError(`[lootless] resource ${what}: invalid identifier ${JSON.stringify(name)}`);
  return name;
}

/** Raw SQL fragment for a validated identifier, quoted for the dialect (MySQL reads "x" as a string literal). */
const quote = (dialect, name) => new Sql([dialect === 'mysql' ? `\`${name}\`` : `"${name}"`], []);
const join = (parts, sep) => parts.reduce((acc, p, i) => (i === 0 ? p : new Sql([...acc.chunks.slice(0, -1), acc.chunks.at(-1) + sep + p.chunks[0], ...p.chunks.slice(1)], [...acc.params, ...p.params])), new Sql([''], []));
const raw = (text) => new Sql([text], []);
// the same rule as the sql tag: scalars only (some drivers expand arrays and objects into SQL)
const val = (v) => new Sql(['', ''], [checkValue(v)]);
const cat = (...parts) => parts.reduce((acc, p) => new Sql([...acc.chunks.slice(0, -1), acc.chunks.at(-1) + p.chunks[0], ...p.chunks.slice(1)], [...acc.params, ...p.params]), new Sql([''], []));

export function defineResource(broker, name, options) {
  if (!options || typeof options !== 'object') throw new TypeError(`[lootless] resource ${name}: options are required`);
  for (const k of Object.keys(options)) if (!KEYS.has(k)) throw new Error(`[lootless] resource ${name}: unknown option "${k}"`);
  const db = options.db;
  if (!db || typeof db.query !== 'function' || !DIALECTS.has(db.dialect)) {
    throw new TypeError(`[lootless] resource ${name}: db must be an adapter { dialect: 'postgres' | 'sqlite' | 'mysql', query(sql) } (see dbAdapters)`);
  }
  const table = ident(options.table ?? name, 'table');
  const idCol = ident(options.id ?? 'id', 'id');
  const ownerCol = ident(options.owner, 'owner (the column holding the user id)');
  const columns = options.columns;
  if (!columns || typeof columns !== 'object' || Object.keys(columns).length === 0) throw new TypeError(`[lootless] resource ${name}: columns must declare at least one column with its schema`);
  const cols = Object.keys(columns).map((c) => ident(c, 'column'));
  for (const c of cols) if (c === idCol || c === ownerCol) throw new Error(`[lootless] resource ${name}: "${c}" is set by the resource and cannot be a writable column`);
  if (cols.includes('id')) throw new Error(`[lootless] resource ${name}: a column named "id" would clash with the id argument of get, update, and delete`);
  const schemas = Object.fromEntries(cols.map((c) => [c, toSchema(columns[c])]));
  const extra = (options.select ?? []).map((c) => ident(c, 'select'));
  const encrypted = new Set(options.encrypted ?? []);
  for (const c of encrypted) if (!cols.includes(c)) throw new Error(`[lootless] resource ${name}: encrypted column "${c}" is not in columns`);
  if (encrypted.size > 0 && !broker.hasVault) throw new Error(`[lootless] resource ${name}: encrypted columns need createIsolation({ vault })`);
  const ops = options.ops ?? ALL_OPS;
  for (const op of ops) if (!ALL_OPS.includes(op)) throw new Error(`[lootless] resource ${name}: unknown op "${op}" (use ${ALL_OPS.join(', ')})`);
  const listOpts = options.list ?? {};
  for (const k of Object.keys(listOpts)) if (!LIST_KEYS.has(k)) throw new Error(`[lootless] resource ${name}: unknown list option "${k}"`);
  const maxList = listOpts.limit ?? 100;
  if (!Number.isSafeInteger(maxList) || maxList < 1 || maxList > 10_000) throw new TypeError(`[lootless] resource ${name}: list.limit must be 1..10000`);
  const orderBy = listOpts.orderBy === undefined ? null : ident(listOpts.orderBy, 'list.orderBy');
  if (orderBy && ![idCol, ...cols, ...extra].includes(orderBy)) throw new Error(`[lootless] resource ${name}: list.orderBy must be a selected column`);

  const q = (n) => quote(db.dialect, n);
  const T = q(table);
  const selected = join([idCol, ownerCol, ...cols, ...extra].map(q), ', ');
  const field = (c) => `${table}.${c}`;
  const mine = (cap) => cat(q(ownerCol), raw(' = '), val(cap.sub));
  const byId = (id, cap) => cat(raw('WHERE '), q(idCol), raw(' = '), val(id), raw(' AND '), mine(cap));
  const run = async (sql) => {
    const rows = await db.query(sql);
    return Array.isArray(rows) ? rows : [];
  };
  const reveal = async (row, vault) => {
    if (!row) return null;
    const out = { ...row };
    for (const c of encrypted) out[c] = await vault.open(field(c), String(row[idCol]), row[c]);
    return out;
  };
  const getRow = async (cap, id, vault) => {
    const [row] = await run(cat(raw('SELECT '), selected, raw(' FROM '), T, raw(' '), byId(id, cap), raw(' LIMIT 1')));
    return reveal(row ?? null, vault);
  };
  // Writes go only to a row read first and checked here. The database's comparison may be looser than ours
  // (case- or accent-insensitive collations, trailing-space padding, type affinity), so it never decides ownership
  // alone: a row it matched for another user is an error, and the write then targets the stored id.
  const ownRow = async (cap, id) => {
    const rows = await run(cat(raw('SELECT '), q(idCol), raw(', '), q(ownerCol), raw(' FROM '), T, raw(' '), byId(id, cap), raw(' LIMIT 2')));
    if (rows.some((r) => String(r[ownerCol]) !== cap.sub)) {
      throw Object.assign(new Error(`broker: ${name} matched another user's row (make the owner column compare exactly)`), { reason: 'cross_user_result', status: 500 });
    }
    return rows.length === 1 ? rows[0] : null;
  };
  const stored = (row, cap) => cat(raw('WHERE '), q(idCol), raw(' = '), val(row[idCol]), raw(' AND '), mine(cap));
  const def = (op, access, args, fn) => broker.define(`${name}.${op}`, { access, owner: (row) => row[ownerCol], args }, fn);
  const idArg = s.string({ min: 1, max: 100 });

  if (ops.includes('list')) {
    def('list', 'read', { limit: s.int({ min: 1, max: maxList }).optional() }, async (cap, { limit }, { vault }) => {
      const order = orderBy ? cat(raw(' ORDER BY '), q(orderBy), raw(listOpts.desc ? ' DESC' : ' ASC')) : raw('');
      // LIMIT inlined: a validated integer (1..list.limit), and MySQL refuses a prepared LIMIT ? bound as a double
      const rows = await run(cat(raw('SELECT '), selected, raw(' FROM '), T, raw(' WHERE '), mine(cap), order, raw(` LIMIT ${Number(limit ?? maxList)}`)));
      return Promise.all(rows.map((r) => reveal(r, vault)));
    });
  }
  if (ops.includes('get')) {
    def('get', 'read', { id: idArg }, (cap, { id }, { vault }) => getRow(cap, id, vault));
  }
  if (ops.includes('create')) {
    def('create', 'write', schemas, async (cap, args, { vault }) => {
      const id = randomUUID();
      const values = { [idCol]: id, [ownerCol]: cap.sub };
      for (const c of cols) values[c] = args[c] === undefined ? null : encrypted.has(c) ? await vault.seal(field(c), id, args[c]) : args[c];
      const names = Object.keys(values);
      await run(cat(raw('INSERT INTO '), T, raw(' ('), join(names.map(q), ', '), raw(') VALUES ('), join(names.map((n) => val(values[n])), ', '), raw(')')));
      return getRow(cap, id, vault);
    });
  }
  if (ops.includes('update')) {
    // every column optional and without its default: an omitted column keeps its value
    const partial = Object.fromEntries(cols.map((c) => [c, Object.assign(Object.create(Object.getPrototypeOf(schemas[c])), schemas[c], { _optional: true, _default: undefined })]));
    def('update', 'write', { id: idArg, ...partial }, async (cap, { id, ...args }, { vault }) => {
      const row = await ownRow(cap, id);
      if (!row) return null;
      const rowId = String(row[idCol]); // seal with the stored id, the one reads open with
      const set = [];
      for (const c of cols) {
        if (args[c] === undefined) continue;
        set.push(cat(q(c), raw(' = '), val(encrypted.has(c) ? await vault.seal(field(c), rowId, args[c]) : args[c])));
      }
      if (set.length > 0) await run(cat(raw('UPDATE '), T, raw(' SET '), join(set, ', '), raw(' '), stored(row, cap)));
      return getRow(cap, row[idCol], vault);
    });
  }
  if (ops.includes('delete')) {
    def('delete', 'write', { id: idArg }, async (cap, { id }) => {
      const row = await ownRow(cap, id);
      if (!row) return { [idCol]: id, [ownerCol]: cap.sub, deleted: false };
      await run(cat(raw('DELETE FROM '), T, raw(' '), stored(row, cap)));
      return { [idCol]: row[idCol], [ownerCol]: row[ownerCol], deleted: true };
    });
  }
  return { ops: ops.map((op) => `${name}.${op}`), id: idCol };
}

/**
 * Database adapters (duck-typed, no dependencies). Each runs a Sql object with bound parameters.
 *   dbAdapters.sqlite(new DatabaseSync('app.db'))   // node:sqlite, or better-sqlite3
 *   dbAdapters.pg(pool)                             // pg Pool or Client
 *   dbAdapters.mysql(pool)                          // mysql2/promise pool
 */
export const dbAdapters = {
  sqlite: (db) => ({
    dialect: 'sqlite',
    query: async (sql) => {
      const stmt = db.prepare(sql.mysql);
      const params = sql.values.map((v) => (typeof v === 'boolean' ? Number(v) : v));
      return /^\s*SELECT\b/i.test(sql.mysql) ? stmt.all(...params) : (stmt.run(...params), []);
    },
  }),
  pg: (pool) => ({ dialect: 'postgres', query: async (sql) => (await pool.query(sql.text, sql.values)).rows }),
  // execute(), not query(): query() substitutes values into the text on the client (sqlstring), placing them by every
  // "?" in the text, including one inside a string literal or comment, and relying on backslash escapes that the
  // NO_BACKSLASH_ESCAPES sql_mode turns off. execute() sends the values separately (a server-side prepared statement).
  mysql: (pool) => {
    if (typeof pool?.execute !== 'function') throw new TypeError('[lootless] dbAdapters.mysql needs a mysql2 pool or connection (with execute)');
    return {
      dialect: 'mysql',
      query: async (sql) => {
        const [rows] = await pool.execute(sql.mysql, sql.values.map((v) => (typeof v === 'boolean' ? Number(v) : v)));
        return Array.isArray(rows) ? rows : [];
      },
    };
  },
};

