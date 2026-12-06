import { canonical, hmac, hashObject, sameDigest, unseal, verifySignature } from '../contracts/crypto.js';
import { requireThat } from '../contracts/errors.js';
import { parseRecord, projectRecord } from '../contracts/fields.js';
import { policy } from '../policy/rules.js';
import { parseReceipt } from '../queue/receipts.js';

function check(condition, scope, id) {
  requireThat(condition,500,'DATABASE_INTEGRITY_FAILURE',{scope,id});
}

function inspectSubmission(db,row) {
  const c=db.one('SELECT * FROM cases WHERE id=?',row.case_id);
  check(c?.dealer===row.sender,'submission_owner',row.id);
  const record=parseRecord(unseal(db.key,'submission/'+row.id,row.encrypted));
  const body={schema:1,case:row.case_id,ordinal:row.ordinal,record};
  const sender=db.one('SELECT public_key FROM actors WHERE id=?',row.sender);
  verifySignature(sender.public_key,'submission',body,row.signature);
  const commitment=hmac(db.key,'submission-commitment',body);
  check(sameDigest(commitment,row.request_digest),'submission_commitment',row.id);
  return {c,record};
}

function inspectDelivery(db,row,source,record) {
  const grant=db.one('SELECT * FROM permissions WHERE id=?',row.permission);
  check(grant&&grant.case_id===source.id&&row.recipient===source.partner,
    'delivery_scope',row.id);
  const compared=projectRecord(record,source.purpose,JSON.parse(grant.fields));
  const payload=unseal(db.key,'delivery/'+row.id,row.encrypted);
  check(canonical(compared.payload)===canonical(payload)&&canonical(compared.fields)===row.field_names,
    'delivery_projection',row.id);
  const commitment=hmac(db.key,'delivery-commitment',{
    id:row.id, submission:row.submission, permission:row.permission,
    recipient:row.recipient, payload
  });
  check(sameDigest(commitment,row.content_digest),'delivery_commitment',row.id);
  const receipt=db.one('SELECT * FROM receipts WHERE delivery=?',row.id);
  check((row.status==='confirmed')===Boolean(receipt),'receipt_presence',row.id);
  if(receipt){
    const body=parseReceipt({body:JSON.parse(receipt.signed_body),signature:receipt.signature});
    const partner=db.one('SELECT public_key FROM actors WHERE id=?',row.recipient);
    verifySignature(partner.public_key,'receipt',body,receipt.signature);
    check(body.delivery===row.id&&body.lease===row.lease&&body.recipient===row.recipient&&
      body.digest===row.content_digest&&canonical([...body.fields].sort())===row.field_names&&
      receipt.receipt_digest===hashObject(body),'receipt_commitment',row.id);
    check(row.payload_offered_at!==null&&receipt.received_at>=row.payload_offered_at&&receipt.received_at<row.expires_at,
      'receipt_time',row.id);
  }
  if(row.status==='leased'||row.status==='confirmed'){
    check(row.lease&&row.offered_at!==null&&row.expires_at!==null&&
      row.offered_at<row.expires_at&&row.expires_at<=grant.expires_at,'lease_binding',row.id);
  }
}

export function inspectStore(db) {
  const foreign=db.all('PRAGMA foreign_key_check');
  check(foreign.length===0,'foreign_keys','store');
  let cases=0,submissions=0,deliveries=0,receipts=0,after='';
  for(;;){
    const page=db.all('SELECT * FROM cases WHERE id>? ORDER BY id LIMIT 100',after);
    for(const c of page){
      cases++;
      after=c.id;
      let previous=0;
      for(;;){
        const rows=db.all('SELECT * FROM submissions WHERE case_id=? AND ordinal>? ORDER BY ordinal LIMIT 100',c.id,previous);
        for(const row of rows){
          check(row.ordinal===previous+1,'submission_sequence',c.id);
          previous=row.ordinal;
          submissions++;
          const {record}=inspectSubmission(db,row);
          const outbox=db.all('SELECT * FROM deliveries WHERE submission=? ORDER BY id',row.id);
          check(outbox.length>0,'delivery_missing',row.id);
          for(const item of outbox){
            inspectDelivery(db,item,c,record);
            deliveries++;
            if(item.status==='confirmed')receipts++;
          }
        }
        if(rows.length<100)break;
      }
    }
    if(page.length<100)break;
  }
  for(const grant of db.all('SELECT * FROM permissions')){
    const rule=policy(db,grant.policy_id);
    const fields=JSON.parse(grant.fields);
    const caseRow=db.one('SELECT * FROM cases WHERE id=?',grant.case_id);
    const source=db.one('SELECT region FROM actors WHERE id=?',caseRow.dealer);
    const target=db.one('SELECT region FROM actors WHERE id=?',caseRow.partner);
    check(rule.purpose===caseRow.purpose&&rule.source_region===source.region&&rule.target_region===target.region,
      'permission_policy_scope',grant.id);
    check(fields.every(field=>JSON.parse(rule.fields).includes(field))&&
      grant.expires_at-grant.granted_at<=rule.max_seconds*1000,'permission_limit',grant.id);
    const count=db.one('SELECT count(*) AS n FROM deliveries WHERE permission=?',grant.id).n;
    check(count<=rule.max_deliveries,'permission_quota',grant.id);
  }
  return {cases,submissions,deliveries,receipts};
}
