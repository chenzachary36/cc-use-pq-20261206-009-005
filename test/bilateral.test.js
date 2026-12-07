import assert from 'node:assert/strict';
import test from 'node:test';
import { fixture,reject } from './setup.js';

test('delivery requires both sides: a single decision never opens pickup',async t=>{
  const f=await fixture(t);
  const p=await f.rule();
  await f.openCase();
  const missing=side=>assert.rejects(f.submit(),error=>{
    assert.equal(error.status,409);
    assert.equal(error.message,'PERMISSION_REQUIRED');
    assert.equal(error.body.side,side);
    return true;
  });
  const exportOnly=await f.grantSide('export',p.export);
  await missing('import');
  let view=await f.request('dealer','cases/case-one');
  assert.equal(view.bilateral.export.active,true);
  assert.equal(view.bilateral.import.active,false);
  assert.equal(view.bilateral.deliverable,false);
  assert.deepEqual(view.bilateral.awaiting.import,['fault','model']);
  await f.revoke(exportOnly.id,'export');
  const importOnly=await f.grantSide('import',p.import);
  await missing('export');
  view=await f.request('dealer','cases/case-one');
  assert.equal(view.bilateral.export.active,false);
  assert.equal(view.bilateral.import.active,true);
  assert.deepEqual(view.bilateral.awaiting.export,['fault','model']);
  assert.equal(importOnly.side,'import');
  await f.grantSide('export',p.export);
  assert.equal((await f.submit()).deliveries.length,1);
});

test('jointly approved minimum ships first while other fields await the receiving side',async t=>{
  const f=await fixture(t);
  const p=await f.rule();
  await f.openCase();
  const exportPermit=await f.grantSide('export',p.export,['model','fault','shopNote']);
  const importPermit=await f.grantSide('import',p.import,['model','fault']);
  const s=await f.submit();
  const first=s.deliveries[0];
  assert.deepEqual(first.fields,['fault','model']);
  assert.deepEqual(s.withheld,['customerRef','mileageBand','part','quantity','shopNote']);
  let view=await f.request('dealer','cases/case-one');
  assert.deepEqual(view.bilateral.joint,['fault','model']);
  assert.deepEqual(view.bilateral.awaiting.import,['shopNote']);
  assert.deepEqual(view.bilateral.awaiting.export,[]);
  const offered=await f.offer(first.id);
  assert.deepEqual((await f.payload(offered)).payload,{model:'sample-bike',fault:'cosmetic'});
  const confirmed=await f.confirm(offered);
  await f.revoke(importPermit.id,'import','Internal review completed');
  const wider=await f.grantSide('import',p.import,['model','fault','shopNote']);
  const reissued=await f.request('dealer','submissions/'+s.id+'/reissue','POST',{
    exportPermission:exportPermit.id,importPermission:wider.id
  });
  assert.deepEqual(reissued.fields,['fault','model','shopNote']);
  const second=await f.payload(await f.offer(reissued.id));
  assert.equal(second.payload.shopNote,f.sample.shopNote);
  await f.confirm(await f.offer(reissued.id));
  const history=await f.history();
  const deliveries=history.entries[0].deliveries;
  const original=deliveries.find(item=>item.id===first.id);
  const widened=deliveries.find(item=>item.id===reissued.id);
  assert.deepEqual(original.permissions,{export:exportPermit.id,import:importPermit.id});
  assert.deepEqual(widened.permissions,{export:exportPermit.id,import:wider.id});
  assert.equal(original.status,'confirmed');
  assert.notEqual(original.policies.export,original.policies.import);
  const receipt=await f.request('dealer','receipts/'+first.id);
  assert.deepEqual(receipt.permissions,{export:exportPermit.id,import:importPermit.id});
  assert.equal(receipt.digest,confirmed.digest);
  view=await f.request('dealer','cases/case-one');
  assert.deepEqual(view.bilateral.joint,['fault','model','shopNote']);
  assert.deepEqual(view.bilateral.awaiting.import,[]);
});

test('a unilateral tightening cancels only its own basis and never overrides the other side',async t=>{
  const f=await fixture(t);
  const p=await f.rule();
  await f.openCase();
  const permits=await f.grant(p,['model','fault','shopNote']);
  const s=await f.submit();
  const queued=s.deliveries[0];
  const offered=await f.offer(queued.id);
  assert.equal((await f.payload(offered)).payload.shopNote,f.sample.shopNote);
  const tightened=await f.ruleSide('export',['model','fault'],{expectedRevision:1});
  assert.equal(tightened.revision,2);
  assert.equal((await f.status(queued.id)).reason,'export_policy_superseded');
  await reject(f.payload(offered),410,'LEASE_INACTIVE');
  const view=await f.request('dealer','cases/case-one');
  const importPermit=view.permissions.find(entry=>entry.side==='import');
  assert.equal(importPermit.status,'active');
  assert.equal(importPermit.policyRevision,1);
  assert.equal(view.bilateral.import.active,true);
  assert.equal(view.bilateral.deliverable,false);
  const fresh=await f.grantSide('export',tightened,['model','fault']);
  const reissued=await f.request('dealer','submissions/'+s.id+'/reissue','POST',{
    exportPermission:fresh.id,importPermission:permits.import.id
  });
  assert.deepEqual(reissued.fields,['fault','model']);
  const received=await f.payload(await f.offer(reissued.id));
  assert.deepEqual(received.payload,{model:'sample-bike',fault:'cosmetic'});
  const impact=await f.request('reviewer-central','policies/'+p.import.id+'/impact');
  assert.equal(impact.active,true);
  assert.equal(impact.permissions[0].deliveries.cancelled,1);
});

test('approver jurisdiction binds each decision to its own region',async t=>{
  const f=await fixture(t);
  await reject(f.request('admin','actors','POST',{id:'regionless',kind:'approver'}),422,'VALUE_INVALID');
  await reject(f.request('admin','actors','POST',{
    id:'keyed',kind:'approver',region:'asia',publicKey:'x'
  }),422,'ROLE_FIELDS_INVALID');
  await f.enroll('reviewer-asia','approver','asia');
  await reject(f.request('reviewer-central','policies','POST',{
    side:'export',purpose:'repair',source:'eu-west',target:'eu-central',expectedRevision:0,
    fields:['model','fault'],maxSeconds:600,maxDeliveries:8
  }),403,'APPROVER_REGION_MISMATCH');
  await reject(f.request('reviewer-west','policies','POST',{
    side:'import',purpose:'repair',source:'eu-west',target:'eu-central',expectedRevision:0,
    fields:['model','fault'],maxSeconds:600,maxDeliveries:8
  }),403,'APPROVER_REGION_MISMATCH');
  const p=await f.rule();
  await f.openCase();
  await reject(f.request('reviewer-central','permissions','POST',{
    case:'case-one',policy:p.export.id,fields:['model','fault'],seconds:30
  }),403,'APPROVER_REGION_MISMATCH');
  await reject(f.request('reviewer-asia','permissions','POST',{
    case:'case-one',policy:p.import.id,fields:['model','fault'],seconds:30
  }),403,'APPROVER_REGION_MISMATCH');
  const permits=await f.grant(p);
  await reject(f.request('reviewer-west','permissions/'+permits.import.id+'/revoke','POST',{
    reason:'Wrong side'
  }),403,'APPROVER_REGION_MISMATCH');
  assert.equal((await f.request('dealer','cases/case-one')).bilateral.deliverable,true);
});

test('each side keeps its own revision line and quota accounting',async t=>{
  const f=await fixture(t);
  const p=await f.rule(undefined,{maxDeliveries:4});
  await f.openCase();
  await reject(f.request('reviewer-central','policies','POST',{
    side:'import',purpose:'repair',source:'eu-west',target:'eu-central',expectedRevision:0,
    fields:['model','fault'],maxSeconds:600,maxDeliveries:4
  }),409,'POLICY_REVISION_CHANGED');
  const tighter=await f.ruleSide('import',['model','fault'],{expectedRevision:1,maxDeliveries:1});
  assert.equal(tighter.revision,2);
  const exportPermit=await f.grantSide('export',p.export,['model','fault','shopNote']);
  const importPermit=await f.grantSide('import',tighter,['model','fault']);
  const first=await f.submit();
  assert.deepEqual(first.deliveries[0].fields,['fault','model']);
  await reject(f.submit(2),409,'PERMISSION_QUOTA_EXHAUSTED');
  const view=await f.request('dealer','cases/case-one');
  assert.equal(view.permissions.find(entry=>entry.side==='export').policyRevision,1);
  assert.equal(view.permissions.find(entry=>entry.side==='import').policyRevision,2);
  assert.equal(exportPermit.policyRevision,1);
  assert.equal(importPermit.policyRevision,2);
});

test('preview reports both sides, the joint scope and what awaits each side',async t=>{
  const f=await fixture(t);
  const exportPolicy=await f.ruleSide('export',['model','fault','shopNote']);
  await f.openCase();
  const missing=await f.request('reviewer-west','permissions/preview','POST',{
    case:'case-one',fields:['model','fault','shopNote'],seconds:60
  });
  assert.equal(missing.sides.import.reason,'no_policy');
  assert.equal(missing.eligible,false);
  assert.deepEqual(missing.joint,[]);
  assert.deepEqual(missing.awaiting.import,['fault','model','shopNote']);
  const importPolicy=await f.ruleSide('import',['model','fault','mileageBand']);
  const preview=await f.request('reviewer-central','permissions/preview','POST',{
    case:'case-one',fields:['model','fault','shopNote'],seconds:60
  });
  assert.equal(preview.sides.export.policy,exportPolicy.id);
  assert.equal(preview.sides.import.policy,importPolicy.id);
  assert.deepEqual(preview.sides.import.unapproved,['shopNote']);
  assert.deepEqual(preview.joint,['fault','model']);
  assert.deepEqual(preview.awaiting.import,['shopNote']);
  assert.deepEqual(preview.awaiting.export,[]);
  assert.equal(preview.eligible,false);
  const permits=await f.grant({export:exportPolicy,import:importPolicy});
  assert.equal(permits.export.status,'active');
  const after=await f.request('reviewer-west','permissions/preview','POST',{
    case:'case-one',fields:['model','fault'],seconds:60
  });
  assert.equal(after.sides.export.currentPermission,'active');
  assert.equal(after.eligible,false);
});
