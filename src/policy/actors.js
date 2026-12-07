import { randomBytes } from 'node:crypto';
import { audit } from '../storage/audit.js';
import { hash, publicKey } from '../contracts/crypto.js';
import { enumeration, get, object, requireThat, string, token } from '../contracts/errors.js';
import { regions } from '../contracts/fields.js';

function validToken(value) {
  return typeof value === 'string' && /^[A-Za-z0-9_-]{32,128}$/.test(value);
}
export function bootstrap(db, secret, at) {
  requireThat(validToken(secret),500,'ADMIN_SECRET_INVALID');
  const existing = db.one("SELECT token_hash FROM actors WHERE id='admin'");
  if (existing) {
    requireThat(existing.token_hash === hash(secret),500,'ADMIN_SECRET_MISMATCH');
    return;
  }
  db.run("INSERT INTO actors(id,kind,token_hash) VALUES ('admin','admin',?)",hash(secret));
  audit(db,at,'admin','admin.created','admin');
}

export function actor(db, id) {
  return get(db.one('SELECT * FROM actors WHERE id=?',token(id,'actor')), 'ACTOR_UNKNOWN');
}
export function activeActor(db,id,kind) {
  const row = actor(db,id);
  requireThat(row.kind===kind && row.paused_at===null,409,'ACTOR_INACTIVE');
  return row;
}
export function authenticate(db,credential,kinds) {
  requireThat(validToken(credential),401,'AUTH_REQUIRED');
  const row=db.one('SELECT * FROM actors WHERE token_hash=?',hash(credential));
  requireThat(row && row.paused_at===null,401,'AUTH_INACTIVE');
  requireThat(kinds.includes(row.kind),403,'ROLE_DENIED');
  return row;
}
export function register(db,admin,input,at) {
  object(input,['id','kind'],['region','publicKey']);
  const id=token(input.id,'id');
  const kind=enumeration(input.kind,['dealer','partner','approver','auditor'],'kind');
  const endpoint = kind==='dealer' || kind==='partner';
  if (endpoint) {
    enumeration(input.region,regions,'region');
    publicKey(input.publicKey);
  } else if (kind==='approver') {
    enumeration(input.region,regions,'region');
    requireThat(!Object.hasOwn(input,'publicKey'),422,'ROLE_FIELDS_INVALID');
  } else {
    requireThat(!Object.hasOwn(input,'region') && !Object.hasOwn(input,'publicKey'),422,'ROLE_FIELDS_INVALID');
  }
  const duplicate = db.one('SELECT 1 FROM actors WHERE id=? OR public_key=?',id,input.publicKey??null);
  requireThat(!duplicate,409,'ACTOR_ALREADY_EXISTS');
  const secret=randomBytes(32).toString('base64url');
  db.run('INSERT INTO actors(id,kind,region,token_hash,public_key) VALUES (?,?,?,?,?)',
    id,kind,input.region??null,hash(secret),input.publicKey??null);
  audit(db,at,admin.id,'actor.created',id,{kind,region:input.region??null});
  return {id,kind,region:input.region??null,credential:secret};
}
export function pause(db,admin,id,input,at) {
  object(input,['reason']);
  const reason=string(input.reason,'reason');
  const row=actor(db,id);
  requireThat(row.kind!=='admin',409,'ADMIN_PAUSE_DENIED');
  if (row.paused_at!==null) return {id,pausedAt:row.paused_at,repeated:true};
  db.run('UPDATE actors SET paused_at=? WHERE id=?',at,id);
  audit(db,at,admin.id,'actor.paused',id,{reason});
  return {id,pausedAt:at,repeated:false};
}
