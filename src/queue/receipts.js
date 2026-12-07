import { canonical, hashObject, verifySignature } from '../contracts/crypto.js';
import { digest, distinct, enumeration, get, object, requireThat, sequence, token, whole } from '../contracts/errors.js';
import { fieldNames } from '../contracts/fields.js';
import { delivery, verifyLease } from './outbox.js';
import { audit } from '../storage/audit.js';

export function parseReceipt(input) {
  object(input,['body','signature']);
  const body=object(input.body,['schema','delivery','lease','recipient','digest','fields']);
  whole(body.schema,'schema',1,1);
  digest(body.delivery,'delivery');
  digest(body.lease,'lease');
  token(body.recipient,'recipient');
  digest(body.digest,'digest');
  sequence(body.fields,'fields',1,fieldNames.length);
  for(const field of body.fields) enumeration(field,fieldNames,'field');
  distinct(body.fields,'fields');
  return body;
}
export function recordReceipt(db,partner,input,at) {
  const body=parseReceipt(input);
  requireThat(body.recipient===partner.id,403,'RECIPIENT_MISMATCH');
  const row=delivery(db,body.delivery);
  requireThat(row.recipient===partner.id,404,'DELIVERY_UNKNOWN');
  verifySignature(partner.public_key,'receipt',body,input.signature);
  const receiptDigest=hashObject(body);
  const old=db.one('SELECT * FROM receipts WHERE delivery=?',row.id);
  if(old) {
    requireThat(old.receipt_digest===receiptDigest,409,'RECEIPT_CONFLICT');
    return {delivery:row.id,digest:receiptDigest,acceptedAt:old.received_at,repeated:true,status:row.status};
  }
  verifyLease(db,partner,row.id,body.lease,at);
  requireThat(row.payload_offered_at!==null,409,'PAYLOAD_NOT_REQUESTED');
  requireThat(row.content_digest===body.digest &&
    canonical([...body.fields].sort())===row.field_names,409,'RECEIPT_SCOPE_MISMATCH');
  db.run('INSERT INTO receipts VALUES (?,?,?,?,?)',row.id,canonical(body),input.signature,receiptDigest,at);
  db.run("UPDATE deliveries SET status='confirmed' WHERE id=?",row.id);
  audit(db,at,partner.id,'delivery.confirmed',row.id,{
    exportPermission:row.export_permission,importPermission:row.import_permission,
    digest:receiptDigest,fields:JSON.parse(row.field_names)
  });
  return {delivery:row.id,digest:receiptDigest,acceptedAt:at,repeated:false,status:'confirmed'};
}
export function receiptInfo(db,actor,id) {
  const row=delivery(db,id);
  const submission=db.one('SELECT sender FROM submissions WHERE id=?',row.submission);
  requireThat(actor.kind==='auditor'||actor.kind==='approver'||actor.id===row.recipient||
    actor.id===submission.sender,404,'DELIVERY_UNKNOWN');
  const receipt=get(db.one('SELECT * FROM receipts WHERE delivery=?',row.id),'RECEIPT_UNKNOWN');
  return {delivery:row.id,body:JSON.parse(receipt.signed_body),signature:receipt.signature,
    digest:receipt.receipt_digest,receivedAt:receipt.received_at,
    permissions:{export:row.export_permission,import:row.import_permission}};
}
