import { currentPolicy } from './rules.js';
import { activeActor } from './actors.js';
import { caseRow, permissionStatus } from './permissions.js';
import { fieldsForPurpose } from '../contracts/fields.js';
import { object,requireThat,whole } from '../contracts/errors.js';

export function preview(db,body,at){
  object(body,['case','fields','seconds']);
  const c=caseRow(db,body.case);
  requireThat(c.closed_at===null,409,'CASE_CLOSED');
  const from=activeActor(db,c.dealer,'dealer');
  const to=activeActor(db,c.partner,'partner');
  const rule=currentPolicy(db,c.purpose,from.region,to.region);
  const fields=fieldsForPurpose(c.purpose,body.fields);
  whole(body.seconds,'seconds',1,86400);
  const last=db.one('SELECT * FROM permissions WHERE case_id=? AND revoked_at IS NULL',c.id);
  const status=last?permissionStatus(db,last,at):null;
  if(!rule)return {case:c.id,eligible:false,reason:'no_policy',currentPermission:status};
  const unapproved=fields.filter(field=>!JSON.parse(rule.fields).includes(field));
  const durationOk=body.seconds<=rule.max_seconds;
  return {
    case:c.id,policy:rule.id,revision:rule.revision,
    currentPermission:status,fields,unapproved,
    durationOk,maximumSeconds:rule.max_seconds,maxDeliveries:rule.max_deliveries,
    eligible:status!=='active'&&unapproved.length===0&&durationOk
  };
}
