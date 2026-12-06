import { canonical, hmac, sameDigest } from '../contracts/crypto.js';
import { requireThat, whole } from '../contracts/errors.js';

const origin = '0'.repeat(64);

function keyFor(db, row) {
  return hmac(db.key, 'audit', {
    seq: row.seq, at: row.at, actor: row.actor, kind: row.kind,
    subject: row.subject, details: row.details, previous: row.previous
  });
}

export function audit(db, at, actor, kind, subject, details = {}) {
  const last = db.one('SELECT seq,mac FROM audit ORDER BY seq DESC LIMIT 1');
  const row = { seq: (last?.seq ?? 0) + 1, at, actor, kind, subject,
    details: canonical(details), previous: last?.mac ?? origin };
  const mac = keyFor(db, row);
  db.run('INSERT INTO audit VALUES (?,?,?,?,?,?,?,?)',
    row.seq, at, actor, kind, subject, row.details, row.previous, mac);
  return { seq: row.seq, mac };
}

export function verifyAudit(db) {
  let seq = 0;
  let mac = origin;
  for (;;) {
    const page = db.all('SELECT * FROM audit WHERE seq>? ORDER BY seq LIMIT 100', seq);
    for (const row of page) {
      requireThat(row.seq === seq + 1 && row.previous === mac &&
        sameDigest(row.mac, keyFor(db, row)), 500, 'AUDIT_CHAIN_UNVERIFIED', { seq: row.seq });
      seq = row.seq;
      mac = row.mac;
    }
    if (page.length < 100) return { seq, mac };
  }
}

export function pageAudit(db, after = 0, limit = 50) {
  whole(after,'after');
  whole(limit,'limit',1,100);
  const rows = db.all('SELECT * FROM audit WHERE seq>? ORDER BY seq LIMIT ?', after, limit + 1);
  const entries = rows.slice(0,limit).map(row => ({ ...row, details: JSON.parse(row.details) }));
  return { entries, next: rows.length > limit ? entries.at(-1).seq : null };
}
