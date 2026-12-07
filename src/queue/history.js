import { caseRow, permission } from '../policy/permissions.js';
import { mayReadCase } from './cases.js';
import { get,requireThat,whole } from '../contracts/errors.js';

export function caseHistory(db,actor,id,after,limit) {
  whole(after,'after');
  whole(limit,'limit',1,100);
  const c=caseRow(db,id);
  mayReadCase(c,actor);
  const rows=db.all(`SELECT * FROM submissions WHERE case_id=? AND ordinal>?
    ORDER BY ordinal LIMIT ?`,id,after,limit+1);
  const entries=[];
  for(const row of rows.slice(0,limit)){
    const all=db.all(`SELECT d.*,r.receipt_digest,r.received_at FROM deliveries d
      LEFT JOIN receipts r ON r.delivery=d.id WHERE d.submission=? ORDER BY d.created_at,d.id`,row.id);
    const visible=all.filter(item=>actor.kind!=='partner'||item.recipient===actor.id);
    if(actor.kind==='partner'&&!visible.length)continue;
    entries.push({
      submission:row.id,ordinal:row.ordinal,createdAt:row.created_at,
      deliveries:visible.map(item=>{
        const basis={
          export:permission(db,item.export_permission),
          import:permission(db,item.import_permission)
        };
        return {
          id:item.id,
          permissions:{export:item.export_permission,import:item.import_permission},
          policies:{export:basis.export.policy_id,import:basis.import.policy_id},
          recipient:item.recipient,fields:JSON.parse(item.field_names),status:item.status,
          reason:item.reason,leaseIssuedAt:item.offered_at,responsePreparedAt:item.payload_offered_at,
          receipt:item.receipt_digest?{digest:item.receipt_digest,at:item.received_at}:null
        };
      })
    });
  }
  return {case:id,entries,next:rows.length>limit?rows[limit-1].ordinal:null};
}

export function policyImpact(db,actor,policyId){
  const policy=get(db.one('SELECT * FROM policies WHERE id=?',policyId),'POLICY_UNKNOWN');
  const column=policy.side==='export'?'d.export_permission':'d.import_permission';
  const active=db.all(`SELECT p.id,p.case_id,p.expires_at,p.revoked_at,p.revoke_reason,
    (SELECT count(*) FROM deliveries d WHERE ${column}=p.id AND d.status='queued') AS queued,
    (SELECT count(*) FROM deliveries d WHERE ${column}=p.id AND d.status='leased') AS leased,
    (SELECT count(*) FROM deliveries d WHERE ${column}=p.id AND d.status='confirmed') AS confirmed,
    (SELECT count(*) FROM deliveries d WHERE ${column}=p.id AND d.status='cancelled') AS cancelled
    FROM permissions p WHERE p.policy_id=? ORDER BY p.granted_at,p.id`,policyId);
  return {policy:policyId,side:policy.side,revision:policy.revision,active:policy.superseded_at===null,
    permissions:active.map(row=>({
      permission:row.id,case:row.case_id,expiresAt:row.expires_at,revokedAt:row.revoked_at,
      deliveries:{queued:row.queued,leased:row.leased,confirmed:row.confirmed,cancelled:row.cancelled}
    }))};
}
