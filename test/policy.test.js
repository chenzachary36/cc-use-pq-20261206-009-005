import assert from 'node:assert/strict';
import test from 'node:test';
import { fixture,reject,keys } from './setup.js';
import { fieldsForPurpose,parseRecord,projectRecord } from '../src/contracts/fields.js';
import { signature } from '../src/contracts/crypto.js';

test('purpose policy rejects inappropriate fields and distinguishes actual absent data',()=>{
  assert.deepEqual(fieldsForPurpose('parts',['quantity','model','part']),['model','part','quantity']);
  assert.throws(()=>fieldsForPurpose('parts',['quantity','model','customerRef','part']),/VALUE_INVALID/);
  assert.throws(()=>fieldsForPurpose('repair',['model']),/REQUIRED_PURPOSE_FIELDS_MISSING/);
  assert.throws(()=>parseRecord({quantity:0}),/NUMBER_INVALID/);
  assert.throws(()=>parseRecord({purchaseMonth:'2026-14'}),/MONTH_INVALID/);
  assert.throws(()=>parseRecord({unknown:'text'}),/FIELD_UNKNOWN/);
  const record=parseRecord({model:'bike',fault:'wear',customerRef:'person'});
  const result=projectRecord(record,'repair',['fault','model','shopNote']);
  assert.deepEqual(result,{payload:{model:'bike',fault:'wear'},fields:['fault','model'],withheld:['customerRef']});
});

test('only the exact route and purpose authorize grant and fields remain a subset',async t=>{
  const f=await fixture(t);
  const policies=await f.rule(['model','fault']);
  await f.openCase();
  const preview=await f.request('reviewer-west','permissions/preview','POST',{
    case:'case-one',fields:['model','fault','shopNote'],seconds:50
  });
  assert.equal(preview.eligible,false);
  assert.deepEqual(preview.sides.export.unapproved,['shopNote']);
  assert.deepEqual(preview.sides.import.unapproved,['shopNote']);
  assert.equal(preview.sides.export.policy,policies.export.id);
  assert.equal(preview.sides.import.policy,policies.import.id);
  assert.deepEqual(preview.joint,['fault','model']);
  assert.deepEqual(preview.awaiting.export,[]);
  assert.deepEqual(preview.awaiting.import,[]);
  await reject(f.grantSide('export',policies.export,['model','fault','shopNote']),403,'FIELD_SCOPE_TOO_WIDE');
  const other=await f.ruleSide('export',['model','fault'],{target:'asia'});
  await reject(f.grantSide('export',other),409,'POLICY_NOT_CURRENT');
  const allowed=await f.grant(policies);
  assert.equal(allowed.export.status,'active');
  assert.equal(allowed.import.status,'active');
  assert.deepEqual(allowed.export.fields,['fault','model']);
  await reject(f.grantSide('export',policies.export),409,'PERMISSION_ALREADY_ACTIVE');
  const again=await f.request('reviewer-central','permissions/preview','POST',{
    case:'case-one',fields:['model','fault'],seconds:20
  });
  assert.equal(again.sides.export.currentPermission,'active');
  assert.equal(again.sides.import.currentPermission,'active');
  assert.equal(again.eligible,false);
});

test('separate dealer and approver roles prevent self-grant or using another case',async t=>{
  const f=await fixture(t);
  const p=await f.rule();
  await f.openCase();
  await reject(f.request('dealer','permissions','POST',{
    case:'case-one',policy:p.export.id,fields:['model','fault'],seconds:30
  }),403,'ROLE_DENIED');
  await f.grant(p);
  await reject(f.submit(1,f.sample,'case-one','other-shop'),404,'CASE_UNKNOWN');
  await reject(f.request('alternate','cases/case-one'),404,'CASE_UNKNOWN');
  await reject(f.request('garage','policies'),403,'ROLE_DENIED');
  assert.equal((await f.request('dealer','cases/case-one')).partner,'garage');
  assert.deepEqual(await f.getQueue('alternate'),[]);
});

test('revision compare-and-set handles concurrent proposals and cancels pending authorizations',async t=>{
  const f=await fixture(t);
  const p=await f.rule();
  const grant=await f.openCase().then(()=>f.grant(p,['model','fault','shopNote']));
  const s=await f.submit();
  const old=s.deliveries[0];
  const claimed=await f.offer(old.id);
  assert.equal((await f.payload(claimed)).payload.shopNote,f.sample.shopNote);
  const [a,b]=await Promise.allSettled([
    f.ruleSide('export',['model','fault'],{expectedRevision:1}),
    f.ruleSide('export',['model','fault','mileageBand'],{expectedRevision:1})
  ]);
  assert.equal([a,b].filter(x=>x.status==='fulfilled').length,1);
  assert.equal([a,b].find(x=>x.status==='rejected').reason.message,'POLICY_REVISION_CHANGED');
  const winner=[a,b].find(x=>x.status==='fulfilled').value;
  assert.equal(winner.revision,2);
  assert.equal((await f.status(old.id)).reason,'export_policy_superseded');
  assert.deepEqual(await f.getQueue(),[]);
  await reject(f.payload(claimed),410,'LEASE_INACTIVE');
  const view=await f.request('dealer','cases/case-one');
  const importPermit=view.permissions.find(entry=>entry.side==='import');
  assert.equal(importPermit.status,'active');
  assert.equal(importPermit.policyRevision,1);
  const fresh=await f.grantSide('export',winner);
  const reissued=await f.request('dealer','submissions/'+s.id+'/reissue','POST',{
    exportPermission:fresh.id,importPermission:grant.import.id
  });
  assert.notEqual(reissued.id,old.id);
  assert.equal(reissued.permissions.export,fresh.id);
  assert.equal(reissued.permissions.import,grant.import.id);
  const received=await f.payload(await f.offer(reissued.id));
  assert.deepEqual(received.payload,{model:f.sample.model,fault:f.sample.fault});
  const impact=await f.request('reviewer-west','policies/'+p.export.id+'/impact');
  assert.equal(impact.active,false);
  assert.equal(impact.side,'export');
  assert.equal(impact.permissions[0].permission,grant.export.id);
  assert.equal(impact.permissions[0].deliveries.cancelled,1);
});

test('grant expiration and quota are independent and rollback preserves ordinals',async t=>{
  const f=await fixture(t);
  const p=await f.rule(undefined,{maxDeliveries:1});
  await f.openCase();
  const a=await f.grant(p,undefined,undefined,1);
  const first=await f.submit();
  await reject(f.submit(2),409,'PERMISSION_QUOTA_EXHAUSTED');
  assert.equal((await f.history()).entries.length,1);
  f.advance(1000);
  await reject(f.submit(2),409,'PERMISSION_INACTIVE');
  assert.equal((await f.status(first.deliveries[0].id)).reason,'export_expired');
  const b=await f.grant(p);
  assert.notEqual(b.export.id,a.export.id);
  assert.notEqual(b.import.id,a.import.id);
  const second=await f.submit(2);
  assert.equal(second.ordinal,2);
  assert.equal(second.deliveries[0].permissions.export,b.export.id);
  assert.equal(second.deliveries[0].permissions.import,b.import.id);
});

test('canonical signed submission retry is idempotent while ordinal changes are refused',async t=>{
  const f=await fixture(t);
  await f.prepare();
  const submitted=await f.submit();
  const same=await f.submit();
  assert.equal(same.repeated,true);
  assert.equal(same.id,submitted.id);
  assert.equal(same.deliveries[0].id,submitted.deliveries[0].id);
  await reject(f.submit(1,{...f.sample,fault:'wear'}),409,'ORDINAL_ALREADY_USED');
  await reject(f.submit(3),409,'ORDINAL_GAP');
  const signed=f.envelope(2);
  await reject(f.request('dealer','submissions','POST',{
    body:{...signed.body,record:{model:'changed',fault:'wear'}},signature:signed.signature
  }),403,'SIGNATURE_INVALID');
  const outsider=keys();
  await reject(f.request('dealer','submissions','POST',{
    body:signed.body,signature:signature(outsider.privateKey,'submission',signed.body)
  }),403,'SIGNATURE_INVALID');
  const good=await f.submit(2);
  assert.equal(good.ordinal,2);
  assert.equal((await f.logs()).filter(row=>row.kind==='submission.accepted').length,2);
});

test('a parts request never exposes repair notes even if they are in the retained submission',async t=>{
  const f=await fixture(t);
  const p=await f.rule(['model','part','quantity'],{purpose:'parts'});
  await f.openCase('parts-one','garage','parts');
  await f.grant(p,['quantity','part','model'],'parts-one');
  const s=await f.submit(1,f.sample,'parts-one');
  assert.deepEqual(s.withheld,['customerRef','fault','mileageBand','shopNote']);
  const projected=await f.payload(await f.offer(s.deliveries[0].id));
  assert.deepEqual(projected.payload,{model:'sample-bike',part:'cover',quantity:2});
  const state=await f.request('garage','cases/parts-one');
  assert.equal(state.rowPurpose,'parts');
  assert.equal(JSON.stringify(state).includes(f.sample.shopNote),false);
});
