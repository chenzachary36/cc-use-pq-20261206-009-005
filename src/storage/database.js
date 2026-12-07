import { DatabaseSync } from 'node:sqlite';
import { schema } from './schema.js';
import { requireThat } from '../contracts/errors.js';
import { hmac, sameDigest } from '../contracts/crypto.js';

export function database(path, key) {
  const db = new DatabaseSync(path);
  try {
    db.exec('PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL;');
    db.exec('PRAGMA journal_mode=WAL; BEGIN IMMEDIATE;');
    const { user_version } = db.prepare('PRAGMA user_version').get();
    requireThat(user_version === 0 || user_version === 2, 500, 'DATABASE_VERSION_UNSUPPORTED');
    if (user_version === 0) {
      db.exec(schema);
      db.prepare('INSERT INTO meta VALUES (?,?)').run('key_check', hmac(key,'db-key', 'service-disclosure'));
    }
    const row = db.prepare('SELECT value FROM meta WHERE name=?').get('key_check');
    requireThat(row && sameDigest(row.value, hmac(key,'db-key','service-disclosure')),
      500, 'MASTER_KEY_MISMATCH');
    db.exec('COMMIT');
  } catch (error) {
    db.close();
    throw error;
  }
  let inside = false;
  return {
    key,
    one(sql, ...values) { return db.prepare(sql).get(...values); },
    all(sql, ...values) { return db.prepare(sql).all(...values); },
    run(sql, ...values) { return db.prepare(sql).run(...values); },
    atomic(fn) {
      requireThat(!inside, 500, 'NESTED_TRANSACTION');
      db.exec('BEGIN IMMEDIATE');
      inside = true;
      try {
        const value = fn();
        requireThat(typeof value?.then !== 'function', 500, 'ASYNC_TRANSACTION');
        db.exec('COMMIT');
        return value;
      } catch (error) {
        db.exec('ROLLBACK');
        throw error;
      } finally {
        inside = false;
      }
    },
    close() { db.close(); }
  };
}
