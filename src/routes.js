import { pageAudit, verifyAudit } from './storage/audit.js';
import { register, pause } from './policy/actors.js';
import { policies, publishPolicy } from './policy/rules.js';
import { grant, revoke } from './policy/permissions.js';
import { caseInfo, closeCase, openCase } from './queue/cases.js';
import { submit, reissue, submissionInfo } from './queue/submissions.js';
import { listQueue, offer, readPayload, release } from './queue/outbox.js';
import { recordReceipt, receiptInfo } from './queue/receipts.js';
import { inspectStore } from './storage/integrity.js';
import { preview } from './policy/preview.js';
import { deliveryStatus, withdrawDelivery } from './queue/withdrawals.js';
import { caseHistory, policyImpact } from './queue/history.js';
import { requireThat, whole } from './contracts/errors.js';

function integer(query,key,defaultValue){
  const values=query.getAll(key);
  if(!values.length)return defaultValue;
  requireThat(values.length===1&&/^(0|[1-9]\d*)$/.test(values[0]),400,'QUERY_INVALID');
  return whole(Number(values[0]),key);
}
function checkQuery(url,allowed){
  for(const key of url.searchParams.keys())requireThat(allowed.includes(key),400,'QUERY_INVALID');
}
const managers=['admin','approver','auditor'];
const participants=['dealer','partner','approver','auditor','admin'];

export function routes(db,leaseMs) {
  return [
    {method:'POST',path:/^\/v1\/actors$/,roles:['admin'],body:true,
      handle:({actor,body,at})=>register(db,actor,body,at)},
    {method:'POST',path:/^\/v1\/actors\/([^/]+)\/pause$/,roles:['admin'],body:true,reconcile:true,
      handle:({actor,args:[id],body,at})=>pause(db,actor,id,body,at)},
    {method:'POST',path:/^\/v1\/policies$/,roles:['approver'],body:true,reconcile:true,
      handle:({actor,body,at})=>publishPolicy(db,actor,body,at)},
    {method:'GET',path:/^\/v1\/policies$/,roles:managers,
      handle:()=>policies(db)},
    {method:'POST',path:/^\/v1\/cases$/,roles:['dealer'],body:true,
      handle:({actor,body,at})=>openCase(db,actor,body,at)},
    {method:'GET',path:/^\/v1\/cases\/([^/]+)$/,roles:participants,
      handle:({actor,args:[id],at})=>caseInfo(db,actor,id,at)},
    {method:'POST',path:/^\/v1\/cases\/([^/]+)\/close$/,roles:['dealer'],body:true,reconcile:true,
      handle:({actor,args:[id],body,at})=>closeCase(db,actor,id,body,at)},
    {method:'POST',path:/^\/v1\/permissions\/preview$/,roles:['approver'],body:true,
      handle:({body,at})=>preview(db,body,at)},
    {method:'GET',path:/^\/v1\/policies\/([^/]+)\/impact$/,roles:managers,
      handle:({actor,args:[id]})=>policyImpact(db,actor,id)},
    {method:'GET',path:/^\/v1\/cases\/([^/]+)\/history$/,roles:participants,query:true,
      handle:({actor,args:[id],url})=>{
        checkQuery(url,['after','limit']);
        return caseHistory(db,actor,id,integer(url.searchParams,'after',0),integer(url.searchParams,'limit',50));
      }},
    {method:'GET',path:/^\/v1\/integrity$/,roles:['auditor','admin'],
      handle:()=>({audit:verifyAudit(db),store:inspectStore(db)})},
    {method:'POST',path:/^\/v1\/permissions$/,roles:['approver'],body:true,reconcile:true,
      handle:({actor,body,at})=>grant(db,actor,body,at)},
    {method:'POST',path:/^\/v1\/permissions\/([^/]+)\/revoke$/,roles:['approver'],body:true,reconcile:true,
      handle:({actor,args:[id],body,at})=>revoke(db,actor,id,body,at)},
    {method:'POST',path:/^\/v1\/submissions$/,roles:['dealer'],body:true,
      handle:({actor,body,at})=>submit(db,actor,body,at)},
    {method:'GET',path:/^\/v1\/submissions\/([^/]+)$/,roles:['dealer','approver','auditor'],
      handle:({actor,args:[id]})=>submissionInfo(db,actor,id)},
    {method:'POST',path:/^\/v1\/submissions\/([^/]+)\/reissue$/,roles:['dealer'],body:true,
      handle:({actor,args:[id],body,at})=>reissue(db,actor,id,body,at)},
    {method:'POST',path:/^\/v1\/deliveries\/([^/]+)\/withdraw$/,roles:['dealer'],body:true,
      handle:({actor,args:[id],body,at})=>withdrawDelivery(db,actor,id,body,at)},
    {method:'GET',path:/^\/v1\/deliveries\/([^/]+)$/,roles:['dealer','partner','approver','auditor'],
      handle:({actor,args:[id]})=>deliveryStatus(db,actor,id)},
    {method:'GET',path:/^\/v1\/queue$/,roles:['partner'],query:true,
      handle:({actor,url})=>{
        checkQuery(url,['limit']);
        return listQueue(db,actor,integer(url.searchParams,'limit',50));
      }},
    {method:'POST',path:/^\/v1\/queue\/([^/]+)\/offer$/,roles:['partner'],
      handle:({actor,args:[id],at})=>offer(db,actor,id,at,leaseMs)},
    {method:'GET',path:/^\/v1\/queue\/([^/]+)\/payload$/,roles:['partner'],
      handle:({actor,args:[id],headers,at})=>readPayload(db,actor,id,headers['x-relay-lease'],at)},
    {method:'POST',path:/^\/v1\/queue\/([^/]+)\/release$/,roles:['partner'],body:true,
      handle:({actor,args:[id],body,at})=>release(db,actor,id,body,at)},
    {method:'POST',path:/^\/v1\/receipts$/,roles:['partner'],body:true,
      handle:({actor,body,at})=>recordReceipt(db,actor,body,at)},
    {method:'GET',path:/^\/v1\/receipts\/([^/]+)$/,roles:['dealer','partner','approver','auditor'],
      handle:({actor,args:[id]})=>receiptInfo(db,actor,id)},
    {method:'GET',path:/^\/v1\/audit$/,roles:['auditor','admin'],query:true,
      handle:({url})=>{
        checkQuery(url,['after','limit']);
        return pageAudit(db,integer(url.searchParams,'after',0),integer(url.searchParams,'limit',50));
      }},
    {method:'GET',path:/^\/v1\/audit\/verify$/,roles:['auditor','admin'],
      handle:()=>verifyAudit(db)}
  ];
}
