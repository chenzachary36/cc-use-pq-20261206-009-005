import { currentPolicy, sides } from './rules.js';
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
  const fields=fieldsForPurpose(c.purpose,body.fields);
  whole(body.seconds,'seconds',1,86400);
  const views={};
  const allowed={};
  for(const side of sides){
    const rule=currentPolicy(db,side,c.purpose,from.region,to.region);
    const last=db.one('SELECT * FROM permissions WHERE case_id=? AND side=? AND revoked_at IS NULL',
      c.id,side);
    const status=last?permissionStatus(db,last,at):null;
    allowed[side]=rule?JSON.parse(rule.fields):[];
    if(!rule){
      views[side]={policy:null,reason:'no_policy',currentPermission:status,eligible:false};
      continue;
    }
    const unapproved=fields.filter(field=>!allowed[side].includes(field));
    const durationOk=body.seconds<=rule.max_seconds;
    views[side]={
      policy:rule.id,revision:rule.revision,currentPermission:status,unapproved,
      durationOk,maximumSeconds:rule.max_seconds,maxDeliveries:rule.max_deliveries,
      eligible:status!=='active'&&unapproved.length===0&&durationOk
    };
  }
  const joint=fields.filter(field=>allowed.export.includes(field)&&allowed.import.includes(field));
  return {
    case:c.id,fields,joint,
    awaiting:{
      export:fields.filter(field=>allowed.import.includes(field)&&!allowed.export.includes(field)),
      import:fields.filter(field=>allowed.export.includes(field)&&!allowed.import.includes(field))
    },
    sides:views,
    eligible:views.export.eligible&&views.import.eligible
  };
}
