import { canonical, randomId } from '../contracts/crypto.js';
import { digest, get, object, requireThat, string, token, whole } from '../contracts/errors.js';
import { fieldsForPurpose } from '../contracts/fields.js';
import { audit } from '../storage/audit.js';
import { activeActor, actor } from './actors.js';
import { currentPolicy, policy, requireJurisdiction } from './rules.js';

export function caseRow(db,id) {
  return get(db.one('SELECT * FROM cases WHERE id=?',token(id,'case')),'CASE_UNKNOWN');
}
export function permission(db,id) {
  return get(db.one('SELECT * FROM permissions WHERE id=?',digest(id,'permission')),'PERMISSION_UNKNOWN');
}
export function permissionStatus(db,row,at) {
  if (row.revoked_at!==null) return 'revoked';
  if (row.expires_at<=at) return 'expired';
  const c=caseRow(db,row.case_id);
  if (c.closed_at!==null) return 'case_closed';
  if (actor(db,c.dealer).paused_at!==null || actor(db,c.partner).paused_at!==null) return 'endpoint_paused';
  if (policy(db,row.policy_id).superseded_at!==null) return 'policy_superseded';
  return 'active';
}
export function currentPermission(db,caseId,side,at) {
  const row=db.one('SELECT * FROM permissions WHERE case_id=? AND side=? AND revoked_at IS NULL',caseId,side);
  requireThat(row,409,'PERMISSION_REQUIRED',{side});
  const status=permissionStatus(db,row,at);
  requireThat(status==='active',409,'PERMISSION_INACTIVE',{side,reason:status});
  return row;
}
export function currentPair(db,caseId,at) {
  return {
    export:currentPermission(db,caseId,'export',at),
    import:currentPermission(db,caseId,'import',at)
  };
}
export function jointFields(exportPermission,importPermission) {
  const allowed=new Set(JSON.parse(importPermission.fields));
  return JSON.parse(exportPermission.fields).filter(field=>allowed.has(field)).sort();
}
export function permissionView(db,row,at) {
  return {
    id:row.id,case:row.case_id,side:row.side,policy:row.policy_id,
    policyRevision:policy(db,row.policy_id).revision,fields:JSON.parse(row.fields),
    grantedAt:row.granted_at,expiresAt:row.expires_at,approvedBy:row.approved_by,
    revokedAt:row.revoked_at,reason:row.revoke_reason,status:permissionStatus(db,row,at)
  };
}
export function grant(db,approver,input,at) {
  object(input,['case','policy','fields','seconds']);
  const c=caseRow(db,input.case);
  requireThat(c.closed_at===null,409,'CASE_CLOSED');
  const dealer=activeActor(db,c.dealer,'dealer');
  const partner=activeActor(db,c.partner,'partner');
  const named=policy(db,digest(input.policy,'policy'));
  const rule=currentPolicy(db,named.side,c.purpose,dealer.region,partner.region);
  requireThat(rule && rule.id===named.id,409,'POLICY_NOT_CURRENT');
  requireJurisdiction(approver,rule.side,dealer.region,partner.region);
  const fields=fieldsForPurpose(c.purpose,input.fields);
  requireThat(fields.every(field=>JSON.parse(rule.fields).includes(field)),403,'FIELD_SCOPE_TOO_WIDE');
  const duration=whole(input.seconds,'seconds',1,rule.max_seconds);
  const previous=db.one('SELECT * FROM permissions WHERE case_id=? AND side=? AND revoked_at IS NULL',
    c.id,rule.side);
  if(previous){
    const status=permissionStatus(db,previous,at);
    requireThat(status!=='active',409,'PERMISSION_ALREADY_ACTIVE',{side:rule.side});
    db.run('UPDATE permissions SET revoked_at=?,revoke_reason=? WHERE id=?',at,status,previous.id);
  }
  const id=randomId();
  db.run(`INSERT INTO permissions(id,case_id,side,policy_id,fields,expires_at,approved_by,granted_at)
    VALUES (?,?,?,?,?,?,?,?)`,id,c.id,rule.side,rule.id,canonical(fields),at+duration*1000,approver.id,at);
  audit(db,at,approver.id,'permission.granted',id,{case:c.id,side:rule.side,policy:rule.id,fields});
  return permissionView(db,permission(db,id),at);
}
export function revoke(db,approver,id,input,at) {
  object(input,['reason']);
  const reason=string(input.reason,'reason');
  const row=permission(db,id);
  const c=caseRow(db,row.case_id);
  requireJurisdiction(approver,row.side,actor(db,c.dealer).region,actor(db,c.partner).region);
  if(row.revoked_at!==null){
    requireThat(row.revoke_reason===reason,409,'REVOKE_ALREADY_RECORDED');
    return permissionView(db,row,at);
  }
  db.run('UPDATE permissions SET revoked_at=?,revoke_reason=? WHERE id=?',at,reason,id);
  audit(db,at,approver.id,'permission.revoked',id,{case:row.case_id,side:row.side,reasonCode:'approval_revoked'});
  return permissionView(db,permission(db,id),at);
}
