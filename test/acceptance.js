import assert from 'node:assert/strict';
import { fixture,reject } from './setup.js';

let cleanup;
const f=await fixture({after(fn){cleanup=fn;}});
try{
  // 两侧各自维护政策版本：出口侧由来源区审核员发布，进口侧由接收区审核员发布
  const exportPolicy=await f.ruleSide('export',['model','fault','shopNote']);
  const importPolicy=await f.ruleSide('import',['model','fault','shopNote']);
  await f.openCase();
  // 分别核准：出口侧批准三个字段，进口侧先批准最低必需字段，shopNote 待内部复核
  const exportPermit=await f.grantSide('export',exportPolicy,['model','fault','shopNote']);
  const initialImport=await f.grantSide('import',importPolicy,['model','fault']);
  // 经销店提交完整来件，只有双边交集部分生成投影
  const first=await f.submit();
  assert.deepEqual(first.deliveries[0].fields,['fault','model']);
  assert.deepEqual(first.withheld,['customerRef','mileageBand','part','quantity','shopNote']);
  let view=await f.request('dealer','cases/case-one');
  assert.deepEqual(view.bilateral.joint,['fault','model']);
  assert.deepEqual(view.bilateral.awaiting.import,['shopNote']);
  // 接收方领取并确认已具双边许可的部分
  const receiver=await f.local();
  const received=await receiver.receive(first.deliveries[0].id);
  assert.deepEqual(received.fields,['fault','model']);
  // 进口侧补齐授权：撤回旧许可并按同一政策版本重新批准更宽范围
  await f.revoke(initialImport.id,'import','Internal review completed');
  const importPermit=await f.grantSide('import',importPolicy,['model','fault','shopNote']);
  const widened=await f.request('dealer','submissions/'+first.id+'/reissue','POST',{
    exportPermission:exportPermit.id,importPermission:importPermit.id
  });
  assert.deepEqual(widened.fields,['fault','model','shopNote']);
  await receiver.receive(widened.id);
  // 出口侧收紧政策：新修订去掉 shopNote，未确认的宽范围交付被阻断
  const second=await f.submit(2,{...f.sample,shopNote:'Unconfirmed internal note'});
  const pending=await f.offer(second.deliveries[0].id);
  assert.equal((await f.payload(pending)).payload.shopNote,'Unconfirmed internal note');
  const tightened=await f.ruleSide('export',['model','fault'],{expectedRevision:1});
  await reject(f.payload(pending),410,'LEASE_INACTIVE');
  const blocked=await f.status(second.deliveries[0].id);
  assert.equal(blocked.reason,'export_policy_superseded');
  assert.ok(blocked.responsePreparedAt);
  assert.equal(blocked.receipt,null);
  // 进口侧状态不被出口侧版本覆盖：进口许可仍然有效
  view=await f.request('dealer','cases/case-one');
  const importState=view.permissions.find(entry=>entry.side==='import'&&entry.status==='active');
  assert.equal(importPermit.id,importState.id);
  assert.equal(importState.policyRevision,1);
  // 出口侧按新修订重新批准后，仍有双边依据的部分继续办理
  const freshExport=await f.grantSide('export',tightened,['model','fault']);
  const narrowed=await f.request('dealer','submissions/'+second.id+'/reissue','POST',{
    exportPermission:freshExport.id,importPermission:importPermit.id
  });
  assert.deepEqual(narrowed.fields,['fault','model']);
  await f.reopen();
  const local=await f.local();
  await local.receive(narrowed.id);
  const data=await local.stored(narrowed.id);
  assert.deepEqual(data.payload,{model:'sample-bike',fault:'cosmetic'});
  assert.deepEqual(data.permissions,{export:freshExport.id,import:importPermit.id});
  // 案件记录可核对每次交付使用的两项批准，已确认回执保持可查
  const history=await f.history('auditor');
  const byId=Object.fromEntries(history.entries.flatMap(entry=>entry.deliveries)
    .map(item=>[item.id,item]));
  assert.deepEqual(byId[first.deliveries[0].id].permissions,
    {export:exportPermit.id,import:initialImport.id});
  assert.deepEqual(byId[widened.id].permissions,{export:exportPermit.id,import:importPermit.id});
  assert.deepEqual(byId[second.deliveries[0].id].permissions,
    {export:exportPermit.id,import:importPermit.id});
  assert.deepEqual(byId[narrowed.id].permissions,{export:freshExport.id,import:importPermit.id});
  assert.equal(byId[first.deliveries[0].id].status,'confirmed');
  assert.equal(byId[widened.id].status,'confirmed');
  assert.equal(byId[second.deliveries[0].id].status,'cancelled');
  assert.equal(byId[narrowed.id].status,'confirmed');
  assert.equal((await f.status(first.deliveries[0].id)).receipt.digest,received.confirmation.digest);
  const integrity=await f.request('auditor','integrity');
  assert.deepEqual(integrity.store,{cases:1,submissions:2,deliveries:4,receipts:3});
  console.log(JSON.stringify({
    jointlyApprovedFirst:received.fields,
    supplementedFields:widened.fields,
    tightenedDisposition:{delivery:second.deliveries[0].id,reason:blocked.reason},
    stillProcessable:narrowed.fields,
    historicalReceipt:received.confirmation.digest,
    integrity
  },null,2));
}finally{
  await cleanup();
}
