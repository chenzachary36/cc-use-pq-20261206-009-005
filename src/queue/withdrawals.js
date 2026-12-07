import { get,object,requireThat,enumeration } from '../contracts/errors.js';
import { audit } from '../storage/audit.js';
import { delivery } from './outbox.js';

const reasons=['submitted_in_error','no_longer_needed','incorrect_record'];
export function withdrawDelivery(db,dealer,id,input,at){
  object(input,['reason']);
  const reason=enumeration(input.reason,reasons,'reason');
  const row=delivery(db,id);
  const source=get(db.one('SELECT sender,case_id FROM submissions WHERE id=?',row.submission),
    'SUBMISSION_UNKNOWN');
  requireThat(source.sender===dealer.id,404,'DELIVERY_UNKNOWN');
  if(row.status==='confirmed'){
    return {delivery:id,status:row.status,withdrawn:false,reason:'already_confirmed'};
  }
  if(row.status==='cancelled'){
    return {delivery:id,status:row.status,withdrawn:true,reason:row.reason,repeated:true};
  }
  db.run("UPDATE deliveries SET status='cancelled',reason=? WHERE id=?",'sender_'+reason,id);
  audit(db,at,dealer.id,'delivery.withdrawn',id,{
    case:source.case_id,reason,responsePrepared:row.payload_offered_at!==null
  });
  return {delivery:id,status:'cancelled',withdrawn:true,reason:'sender_'+reason,repeated:false};
}
export function deliveryStatus(db,actor,id){
  const row=delivery(db,id);
  const source=get(db.one('SELECT sender,case_id,ordinal FROM submissions WHERE id=?',row.submission),
    'SUBMISSION_UNKNOWN');
  requireThat(actor.kind==='auditor'||actor.kind==='approver'||
    actor.id===row.recipient||actor.id===source.sender,404,'DELIVERY_UNKNOWN');
  const receipt=db.one('SELECT receipt_digest,received_at FROM receipts WHERE delivery=?',row.id);
  return {
    delivery:id,case:source.case_id,ordinal:source.ordinal,recipient:row.recipient,
    permissions:{export:row.export_permission,import:row.import_permission},
    fields:JSON.parse(row.field_names),status:row.status,reason:row.reason,
    responsePreparedAt:row.payload_offered_at,
    receipt:receipt?{digest:receipt.receipt_digest,at:receipt.received_at}:null
  };
}
