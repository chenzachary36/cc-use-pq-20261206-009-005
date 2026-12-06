import assert from 'node:assert/strict';
import { fixture,reject } from './setup.js';

let cleanup;
const f=await fixture({after(fn){cleanup=fn;}});
try{
  const first=await f.rule();
  await f.openCase();
  const permit=await f.grant(first,['model','fault','shopNote']);
  const a=await f.submit();
  const b=await f.submit(2,{...f.sample,shopNote:'Unconfirmed internal note'});
  const receiver=await f.local();
  const aResult=await receiver.receive(a.deliveries[0].id);
  assert.equal(aResult.fields.includes('shopNote'),true);
  const pending=await f.offer(b.deliveries[0].id);
  assert.equal((await f.payload(pending)).payload.shopNote,'Unconfirmed internal note');
  const next=await f.rule(['model','fault'],{expectedRevision:1});
  await reject(f.payload(pending),410,'LEASE_INACTIVE');
  const old=await f.status(b.deliveries[0].id);
  assert.equal(old.reason,'policy_superseded');
  assert.ok(old.responsePreparedAt);
  assert.equal(old.receipt,null);
  const revision=await f.grant(next);
  const delivery=await f.request('dealer','submissions/'+b.id+'/reissue','POST',{permission:revision.id});
  await f.reopen();
  const local=await f.local();
  await local.receive(delivery.id);
  const data=await local.stored(delivery.id);
  assert.deepEqual(data.payload,{model:'sample-bike',fault:'cosmetic'});
  assert.equal((await f.status(a.deliveries[0].id)).receipt.digest,aResult.confirmation.digest);
  const integrity=await f.request('auditor','integrity');
  assert.deepEqual(integrity.store,{cases:1,submissions:2,deliveries:3,receipts:2});
  console.log(JSON.stringify({
    supersededPermission:permit.id,pendingDisposition:old.status,updatedFields:Object.keys(data.payload).sort(),
    historicalReceipt:aResult.confirmation.digest,integrity
  },null,2));
}finally{
  await cleanup();
}
