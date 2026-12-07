import { randomId, unseal, hmac, sameDigest } from '../contracts/crypto.js';
import { digest, get, object, requireThat, whole } from '../contracts/errors.js';
import { permission, permissionStatus } from '../policy/permissions.js';
import { audit } from '../storage/audit.js';

export function delivery(db,id) {
  return get(db.one('SELECT * FROM deliveries WHERE id=?',digest(id,'delivery')),'DELIVERY_UNKNOWN');
}
export function basisStatus(db,row,at) {
  for(const side of ['export','import']) {
    const status=permissionStatus(db,permission(db,row[side+'_permission']),at);
    if(status!=='active'){
      return (status==='case_closed'||status==='endpoint_paused')?status:side+'_'+status;
    }
  }
  return 'active';
}
export function cancelInactive(db,at,actor='system') {
  const pending=db.all(`SELECT * FROM deliveries WHERE status IN ('queued','leased') ORDER BY created_at,id`);
  let cancelled=0;
  let released=0;
  for (const row of pending) {
    const reason=basisStatus(db,row,at);
    if(reason!=='active'){
      db.run("UPDATE deliveries SET status='cancelled',reason=? WHERE id=?",reason,row.id);
      audit(db,at,actor,'delivery.cancelled',row.id,{
        exportPermission:row.export_permission,importPermission:row.import_permission,reason
      });
      cancelled++;
    } else if(row.status==='leased' && row.expires_at<=at){
      db.run(`UPDATE deliveries SET status='queued',reason=NULL,lease=NULL,offered_at=NULL,expires_at=NULL,payload_offered_at=NULL WHERE id=?`,row.id);
      audit(db,at,actor,'lease.expired',row.id,{recipient:row.recipient});
      released++;
    }
  }
  return {cancelled,released};
}
function queueView(db,row) {
  const submission=db.one('SELECT case_id,ordinal FROM submissions WHERE id=?',row.submission);
  return {
    id:row.id,case:submission.case_id,ordinal:submission.ordinal,
    permissions:{export:row.export_permission,import:row.import_permission},
    digest:row.content_digest,fields:JSON.parse(row.field_names),status:row.status,
    createdAt:row.created_at
  };
}
export function listQueue(db,partner,limit) {
  whole(limit,'limit',1,100);
  return db.all(`SELECT * FROM deliveries WHERE recipient=? AND status IN ('queued','leased')
    ORDER BY created_at,id LIMIT ?`,partner.id,limit).map(row=>queueView(db,row));
}
function activeBasis(db,row,at) {
  const pair={};
  for(const side of ['export','import']) {
    const grant=permission(db,row[side+'_permission']);
    requireThat(permissionStatus(db,grant,at)==='active',410,'DELIVERY_INACTIVE',{side});
    pair[side]=grant;
  }
  return pair;
}
export function offer(db,partner,id,at,lifetime) {
  const row=delivery(db,id);
  requireThat(row.recipient===partner.id,404,'DELIVERY_UNKNOWN');
  requireThat(row.status==='queued'||row.status==='leased',410,'DELIVERY_FINISHED');
  const pair=activeBasis(db,row,at);
  if(row.status==='leased') return {...offerView(db,row),repeated:true};
  const lease=randomId();
  const expires=Math.min(at+lifetime,pair.export.expires_at,pair.import.expires_at);
  db.run(`UPDATE deliveries SET status='leased',lease=?,offered_at=?,expires_at=? WHERE id=?`,
    lease,at,expires,row.id);
  audit(db,at,partner.id,'lease.issued',row.id,{expiresAt:expires});
  return {...offerView(db,delivery(db,id)),repeated:false};
}
function offerView(db,row) {
  return {...queueView(db,row),lease:row.lease,expiresAt:row.expires_at};
}
export function verifyLease(db,partner,id,lease,at) {
  const row=delivery(db,id);
  requireThat(row.recipient===partner.id,404,'DELIVERY_UNKNOWN');
  requireThat(row.status==='leased'&&row.lease===digest(lease,'lease'),410,'LEASE_INACTIVE');
  requireThat(row.expires_at>at,410,'LEASE_EXPIRED');
  activeBasis(db,row,at);
  return row;
}
export function readPayload(db,partner,id,lease,at) {
  const row=verifyLease(db,partner,id,lease,at);
  const payload=unseal(db.key,'delivery/'+row.id,row.encrypted);
  const expected=hmac(db.key,'delivery-commitment',{
    id:row.id,submission:row.submission,exportPermission:row.export_permission,
    importPermission:row.import_permission,recipient:row.recipient,payload
  });
  requireThat(sameDigest(row.content_digest,expected),500,'STORED_CONTENT_UNVERIFIED');
  if(row.payload_offered_at===null){
    db.run('UPDATE deliveries SET payload_offered_at=? WHERE id=?',at,row.id);
    audit(db,at,partner.id,'payload.response_prepared',row.id,{fields:JSON.parse(row.field_names)});
  }
  return {...offerView(db,row),payload};
}
export function release(db,partner,id,input,at) {
  object(input,['lease']);
  const row=verifyLease(db,partner,id,input.lease,at);
  db.run("UPDATE deliveries SET status='queued',lease=NULL,offered_at=NULL,expires_at=NULL,payload_offered_at=NULL WHERE id=?",row.id);
  audit(db,at,partner.id,'lease.released',row.id);
  return queueView(db,delivery(db,id));
}
