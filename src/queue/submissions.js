import { canonical, hmac, randomId, seal, unseal, verifySignature } from '../contracts/crypto.js';
import { digest, get, object, requireThat, token, whole } from '../contracts/errors.js';
import { parseRecord, projectRecord } from '../contracts/fields.js';
import { currentPair, caseRow, jointFields } from '../policy/permissions.js';
import { policy } from '../policy/rules.js';
import { audit } from '../storage/audit.js';

export function parseSubmission(input) {
  object(input,['body','signature']);
  const body=object(input.body,['schema','case','ordinal','record']);
  whole(body.schema,'schema',1,1);
  token(body.case,'case');
  whole(body.ordinal,'ordinal',1);
  parseRecord(body.record);
  return body;
}
function deliveryReport(row) {
  return {
    id:row.id, submission:row.submission,
    permissions:{export:row.export_permission,import:row.import_permission},
    recipient:row.recipient, fields:JSON.parse(row.field_names), digest:row.content_digest,
    status:row.status, createdAt:row.created_at, reason:row.reason
  };
}
export function submissionReport(db, id) {
  const row=get(db.one('SELECT * FROM submissions WHERE id=?',id),'SUBMISSION_UNKNOWN');
  const deliveries=db.all('SELECT * FROM deliveries WHERE submission=? ORDER BY created_at,id',id)
    .map(deliveryReport);
  return {id:row.id,case:row.case_id,ordinal:row.ordinal,sender:row.sender,createdAt:row.created_at,deliveries};
}
function buildDelivery(db, dealer, c, submission, record, pair, at) {
  const joint=jointFields(pair.export,pair.import);
  for(const side of ['export','import']) {
    const grant=pair[side];
    const limits=policy(db,grant.policy_id);
    const count=db.one(`SELECT count(*) AS n FROM deliveries WHERE ${side}_permission=?`,grant.id).n;
    requireThat(count<limits.max_deliveries,409,'PERMISSION_QUOTA_EXHAUSTED',{side});
  }
  const result=projectRecord(record,c.purpose,joint);
  const id=randomId();
  const contentDigest=hmac(db.key,'delivery-commitment',{
    id, submission:submission.id, exportPermission:pair.export.id, importPermission:pair.import.id,
    recipient:c.partner, payload:result.payload
  });
  db.run(`INSERT INTO deliveries(id,submission,export_permission,import_permission,recipient,
    field_names,content_digest,encrypted,created_at,status) VALUES (?,?,?,?,?,?,?,?,?,'queued')`,
    id,submission.id,pair.export.id,pair.import.id,c.partner,canonical(result.fields),contentDigest,
    seal(db.key,'delivery/'+id,result.payload),at);
  audit(db,at,dealer.id,'delivery.queued',id,{
    case:c.id,exportPermission:pair.export.id,importPermission:pair.import.id,
    recipient:c.partner,fields:result.fields
  });
  return { id, withheld:result.withheld };
}
export function submit(db,dealer,input,at) {
  const body=parseSubmission(input);
  verifySignature(dealer.public_key,'submission',body,input.signature);
  const c=caseRow(db,body.case);
  requireThat(c.dealer===dealer.id,404,'CASE_UNKNOWN');
  const requestDigest=hmac(db.key,'submission-commitment',body);
  const old=db.one('SELECT id,request_digest FROM submissions WHERE case_id=? AND ordinal=?',
    c.id,body.ordinal);
  if(old) {
    requireThat(old.request_digest===requestDigest,409,'ORDINAL_ALREADY_USED');
    return {...submissionReport(db,old.id),repeated:true};
  }
  const pair=currentPair(db,c.id,at);
  const last=db.one('SELECT max(ordinal) AS n FROM submissions WHERE case_id=?',c.id).n;
  requireThat(body.ordinal===(last??0)+1,409,'ORDINAL_GAP',{expected:(last??0)+1});
  const id=randomId();
  db.run('INSERT INTO submissions VALUES (?,?,?,?,?,?,?,?)',id,c.id,dealer.id,body.ordinal,
    requestDigest,input.signature,seal(db.key,'submission/'+id,body.record),at);
  const row={id};
  const delivery=buildDelivery(db,dealer,c,row,body.record,pair,at);
  audit(db,at,dealer.id,'submission.accepted',id,{case:c.id,ordinal:body.ordinal,withheld:delivery.withheld});
  return {...submissionReport(db,id),withheld:delivery.withheld,repeated:false};
}
export function reissue(db,dealer,id,input,at) {
  object(input,['exportPermission','importPermission']);
  const row=get(db.one('SELECT * FROM submissions WHERE id=?',digest(id,'submission')),'SUBMISSION_UNKNOWN');
  const c=caseRow(db,row.case_id);
  requireThat(c.dealer===dealer.id,404,'SUBMISSION_UNKNOWN');
  const pair=currentPair(db,c.id,at);
  requireThat(pair.export.id===digest(input.exportPermission,'permission') &&
    pair.import.id===digest(input.importPermission,'permission'),409,'PERMISSION_CHANGED');
  const old=db.one('SELECT * FROM deliveries WHERE submission=? AND export_permission=? AND import_permission=?',
    id,pair.export.id,pair.import.id);
  if(old)return {...deliveryReport(old),repeated:true};
  const record=unseal(db.key,'submission/'+id,row.encrypted);
  const built=buildDelivery(db,dealer,c,row,record,pair,at);
  return {...deliveryReport(db.one('SELECT * FROM deliveries WHERE id=?',built.id)),repeated:false};
}
export function submissionInfo(db,dealer,id) {
  const row=get(db.one('SELECT * FROM submissions WHERE id=?',digest(id,'submission')),'SUBMISSION_UNKNOWN');
  requireThat(dealer.kind==='auditor'||dealer.kind==='approver'||dealer.id===row.sender,404,'SUBMISSION_UNKNOWN');
  return submissionReport(db,id);
}
