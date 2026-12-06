import { canonical, randomId } from '../contracts/crypto.js';
import { enumeration, get, object, requireThat, whole } from '../contracts/errors.js';
import { fieldsForPurpose, purposes, regions } from '../contracts/fields.js';
import { audit } from '../storage/audit.js';

function view(row) {
  return {
    id:row.id, purpose:row.purpose, source:row.source_region, target:row.target_region,
    revision:row.revision, fields:JSON.parse(row.fields), maxSeconds:row.max_seconds,
    maxDeliveries:row.max_deliveries, approvedBy:row.approved_by,
    activatedAt:row.activated_at, supersededAt:row.superseded_at
  };
}
export function policy(db,id) {
  return get(db.one('SELECT * FROM policies WHERE id=?',id),'POLICY_UNKNOWN');
}
export function currentPolicy(db,purpose,source,target) {
  return db.one(`SELECT * FROM policies WHERE purpose=? AND source_region=?
    AND target_region=? AND superseded_at IS NULL`,purpose,source,target);
}
export function publishPolicy(db,approver,input,at) {
  object(input,['purpose','source','target','expectedRevision','fields','maxSeconds','maxDeliveries']);
  const purpose=enumeration(input.purpose,purposes,'purpose');
  const source=enumeration(input.source,regions,'source');
  const target=enumeration(input.target,regions,'target');
  const fields=fieldsForPurpose(purpose,input.fields);
  whole(input.maxSeconds,'maxSeconds',60,86400);
  whole(input.maxDeliveries,'maxDeliveries',1,1000);
  whole(input.expectedRevision,'expectedRevision');
  const old=currentPolicy(db,purpose,source,target);
  requireThat((old?.revision??0)===input.expectedRevision,409,'POLICY_REVISION_CHANGED',
    {revision:old?.revision??0});
  if (old) db.run('UPDATE policies SET superseded_at=? WHERE id=?',at,old.id);
  const id=randomId();
  db.run(`INSERT INTO policies(id,purpose,source_region,target_region,revision,fields,max_seconds,
    max_deliveries,approved_by,activated_at) VALUES (?,?,?,?,?,?,?,?,?,?)`,
    id,purpose,source,target,input.expectedRevision+1,canonical(fields),input.maxSeconds,
    input.maxDeliveries,approver.id,at);
  audit(db,at,approver.id,'policy.published',id,{
    purpose,source,target,revision:input.expectedRevision+1,fields
  });
  return view(policy(db,id));
}
export function policies(db) {
  return db.all('SELECT * FROM policies ORDER BY purpose,source_region,target_region,revision').map(view);
}
