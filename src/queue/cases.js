import { audit } from '../storage/audit.js';
import { enumeration, object, requireThat, string, token } from '../contracts/errors.js';
import { purposes } from '../contracts/fields.js';
import { activeActor } from '../policy/actors.js';
import { cancelInactive } from './outbox.js';
import { caseRow, permissionView } from '../policy/permissions.js';

export function openCase(db,dealer,input,at) {
  object(input,['id','partner','purpose','subject']);
  const id=token(input.id,'case');
  const partner=activeActor(db,input.partner,'partner');
  const purpose=enumeration(input.purpose,purposes,'purpose');
  const subject=token(input.subject,'subject');
  requireThat(!db.one('SELECT 1 FROM cases WHERE id=?',id),409,'CASE_EXISTS');
  db.run('INSERT INTO cases(id,dealer,partner,purpose,subject,created_at) VALUES (?,?,?,?,?,?)',
    id,dealer.id,partner.id,purpose,subject,at);
  audit(db,at,dealer.id,'case.opened',id,{partner:partner.id,purpose});
  return caseInfo(db,dealer,id,at);
}
export function mayReadCase(row,actor) {
  requireThat(actor.kind==='approver' || actor.kind==='auditor' || actor.kind==='admin' ||
    actor.id===row.dealer || actor.id===row.partner,404,'CASE_UNKNOWN');
}
export function caseInfo(db,actor,id,at) {
  const row=caseRow(db,id);
  mayReadCase(row,actor);
  const permissions=db.all('SELECT * FROM permissions WHERE case_id=? ORDER BY granted_at,id',id)
    .map(p=>permissionView(db,p,at));
  if(actor.kind==='partner') for(const entry of permissions) delete entry.reason;
  const granted={export:[],import:[]};
  const active={export:false,import:false};
  for(const entry of permissions){
    if(entry.status==='active'){
      granted[entry.side]=entry.fields;
      active[entry.side]=true;
    }
  }
  const joint=granted.export.filter(field=>granted.import.includes(field));
  const summary=db.all(`SELECT d.status,count(*) AS count FROM deliveries d JOIN submissions s
    ON s.id=d.submission WHERE s.case_id=? GROUP BY d.status`,id);
  return {id,rowPurpose:row.purpose,dealer:row.dealer,partner:row.partner,closedAt:row.closed_at,
    createdAt:row.created_at,permissions,
    bilateral:{
      export:{active:active.export,fields:granted.export},
      import:{active:active.import,fields:granted.import},
      joint,
      deliverable:active.export&&active.import,
      awaiting:{
        export:granted.import.filter(field=>!granted.export.includes(field)),
        import:granted.export.filter(field=>!granted.import.includes(field))
      }
    },
    summary};
}
export function closeCase(db,dealer,id,input,at) {
  object(input,['reason']);
  string(input.reason,'reason');
  const row=caseRow(db,id);
  requireThat(row.dealer===dealer.id,404,'CASE_UNKNOWN');
  if(row.closed_at!==null) return caseInfo(db,dealer,id,at);
  db.run('UPDATE cases SET closed_at=? WHERE id=?',at,id);
  audit(db,at,dealer.id,'case.closed',id);
  cancelInactive(db,at,dealer.id);
  return caseInfo(db,dealer,id,at);
}
