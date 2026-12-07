export const schema = `
CREATE TABLE meta (
  name TEXT PRIMARY KEY,
  value TEXT NOT NULL
) STRICT;
CREATE TABLE actors (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL CHECK(kind IN ('admin','dealer','partner','approver','auditor')),
  region TEXT,
  token_hash TEXT NOT NULL UNIQUE,
  public_key TEXT UNIQUE,
  paused_at INTEGER
) STRICT;
CREATE TABLE policies (
  id TEXT PRIMARY KEY,
  side TEXT NOT NULL CHECK(side IN ('export','import')),
  purpose TEXT NOT NULL,
  source_region TEXT NOT NULL,
  target_region TEXT NOT NULL,
  revision INTEGER NOT NULL,
  fields TEXT NOT NULL,
  max_seconds INTEGER NOT NULL,
  max_deliveries INTEGER NOT NULL,
  approved_by TEXT NOT NULL REFERENCES actors(id),
  activated_at INTEGER NOT NULL,
  superseded_at INTEGER,
  UNIQUE(side,purpose,source_region,target_region,revision)
) STRICT;
CREATE UNIQUE INDEX current_policy ON policies(side,purpose,source_region,target_region)
  WHERE superseded_at IS NULL;
CREATE TABLE cases (
  id TEXT PRIMARY KEY,
  dealer TEXT NOT NULL REFERENCES actors(id),
  partner TEXT NOT NULL REFERENCES actors(id),
  purpose TEXT NOT NULL,
  subject TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  closed_at INTEGER
) STRICT;
CREATE TABLE permissions (
  id TEXT PRIMARY KEY,
  case_id TEXT NOT NULL REFERENCES cases(id),
  side TEXT NOT NULL CHECK(side IN ('export','import')),
  policy_id TEXT NOT NULL REFERENCES policies(id),
  fields TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  approved_by TEXT NOT NULL REFERENCES actors(id),
  granted_at INTEGER NOT NULL,
  revoked_at INTEGER,
  revoke_reason TEXT
) STRICT;
CREATE UNIQUE INDEX current_permission ON permissions(case_id,side) WHERE revoked_at IS NULL;
CREATE TABLE submissions (
  id TEXT PRIMARY KEY,
  case_id TEXT NOT NULL REFERENCES cases(id),
  sender TEXT NOT NULL REFERENCES actors(id),
  ordinal INTEGER NOT NULL,
  request_digest TEXT NOT NULL,
  signature TEXT NOT NULL,
  encrypted TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  UNIQUE(case_id,ordinal)
) STRICT;
CREATE TABLE deliveries (
  id TEXT PRIMARY KEY,
  submission TEXT NOT NULL REFERENCES submissions(id),
  export_permission TEXT NOT NULL REFERENCES permissions(id),
  import_permission TEXT NOT NULL REFERENCES permissions(id),
  recipient TEXT NOT NULL REFERENCES actors(id),
  field_names TEXT NOT NULL,
  content_digest TEXT NOT NULL,
  encrypted TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('queued','leased','confirmed','cancelled')),
  reason TEXT,
  offered_at INTEGER,
  lease TEXT UNIQUE,
  expires_at INTEGER,
  payload_offered_at INTEGER,
  UNIQUE(submission,export_permission,import_permission)
) STRICT;
CREATE INDEX recipient_queue ON deliveries(recipient,status,created_at,id);
CREATE INDEX delivery_export_permission ON deliveries(export_permission);
CREATE INDEX delivery_import_permission ON deliveries(import_permission);
CREATE TABLE receipts (
  delivery TEXT PRIMARY KEY REFERENCES deliveries(id),
  signed_body TEXT NOT NULL,
  signature TEXT NOT NULL,
  receipt_digest TEXT NOT NULL UNIQUE,
  received_at INTEGER NOT NULL
) STRICT;
CREATE TABLE audit (
  seq INTEGER PRIMARY KEY,
  at INTEGER NOT NULL,
  actor TEXT NOT NULL,
  kind TEXT NOT NULL,
  subject TEXT NOT NULL,
  details TEXT NOT NULL,
  previous TEXT NOT NULL,
  mac TEXT NOT NULL UNIQUE
) STRICT;
PRAGMA user_version=2;
`;
