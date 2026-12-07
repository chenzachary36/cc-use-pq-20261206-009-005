import assert from 'node:assert/strict';
import test from 'node:test';
import { fixture,reject } from './setup.js';
import { signature } from '../src/contracts/crypto.js';

test('a lease belongs to one recipient and no fields are returned until a valid payload request',async t=>{
  const f=await fixture(t);
  await f.prepare();
  const s=await f.submit();
  const id=s.deliveries[0].id;
  const queue=await f.getQueue();
  assert.equal(queue.length,1);
  assert.deepEqual(queue[0].fields,['fault','model']);
  assert.equal(Object.hasOwn(queue[0],'payload'),false);
  await reject(f.offer(id,'alternate'),404,'DELIVERY_UNKNOWN');
  const offered=await f.offer(id);
  assert.equal(offered.repeated,false);
  assert.equal(Object.hasOwn(offered,'payload'),false);
  assert.equal((await f.offer(id)).lease,offered.lease);
  await reject(f.payload(offered,'alternate'),404,'DELIVERY_UNKNOWN');
  await reject(f.confirm(offered),409,'PAYLOAD_NOT_REQUESTED');
  await reject(f.payload({...offered,lease:'a'.repeat(64)}),410,'LEASE_INACTIVE');
  const message=await f.payload(offered);
  assert.deepEqual(message.payload,{fault:'cosmetic',model:'sample-bike'});
  assert.ok((await f.status(id)).responsePreparedAt);
  assert.equal((await f.status(id)).receipt,null);
  assert.equal((await f.logs()).filter(row=>row.kind==='payload.response_prepared').length,1);
});

test('expiry releases old lease and historical receipt cannot be forged or assigned to new lease',async t=>{
  const f=await fixture(t);
  await f.prepare();
  const id=(await f.submit()).deliveries[0].id;
  const first=await f.offer(id);
  await f.payload(first);
  f.advance(1000);
  await reject(f.confirm(first),410,'LEASE_INACTIVE');
  const current=await f.offer(id);
  assert.notEqual(current.lease,first.lease);
  await reject(f.confirm(current),409,'PAYLOAD_NOT_REQUESTED');
  await f.payload(current);
  await reject(f.confirm(current,'garage',{fields:['model']}),409,'RECEIPT_SCOPE_MISMATCH');
  await reject(f.confirm(current,'garage',{digest:'b'.repeat(64)}),409,'RECEIPT_SCOPE_MISMATCH');
  const body=f.receipt(current).body;
  await reject(f.request('garage','receipts','POST',{
    body,signature:signature(f.accounts.alternate.privateKey,'receipt',body)
  }),403,'SIGNATURE_INVALID');
  const accepted=await f.confirm(current);
  assert.equal(accepted.status,'confirmed');
  assert.equal((await f.confirm(current)).digest,accepted.digest);
  assert.equal((await f.history()).entries[0].deliveries[0].receipt.digest,accepted.digest);
});

test('revocation closes pending messages but confirmed deliveries remain historical',async t=>{
  const f=await fixture(t);
  const {permits}=await f.prepare();
  const a=(await f.submit()).deliveries[0];
  const b=(await f.submit(2)).deliveries[0];
  const first=await f.offer(a.id);
  const second=await f.offer(b.id);
  await f.payload(first);
  const receipt=await f.confirm(first);
  await f.payload(second);
  assert.equal((await f.revoke(permits.export.id,'export')).status,'revoked');
  assert.equal((await f.status(a.id)).status,'confirmed');
  assert.equal((await f.status(b.id)).reason,'export_revoked');
  assert.equal((await f.confirm(first)).digest,receipt.digest);
  await reject(f.confirm(second),410,'LEASE_INACTIVE');
  await reject(f.payload(first),410,'LEASE_INACTIVE');
  await reject(f.submit(3),409,'PERMISSION_REQUIRED');
  const history=await f.history();
  assert.equal(history.entries[0].deliveries[0].receipt.digest,receipt.digest);
  assert.ok(history.entries[1].deliveries[0].responsePreparedAt);
});

test('sender cancellation is scoped to an unconfirmed delivery and cannot erase confirmed evidence',async t=>{
  const f=await fixture(t);
  await f.prepare();
  const a=(await f.submit()).deliveries[0];
  const b=(await f.submit(2)).deliveries[0];
  const first=await f.offer(a.id);
  const second=await f.offer(b.id);
  await f.payload(first);
  await f.confirm(first);
  await f.payload(second);
  const withdraw=(id,name='dealer')=>f.request(name,'deliveries/'+id+'/withdraw','POST',
    {reason:'incorrect_record'});
  await reject(withdraw(b.id,'other-shop'),404,'DELIVERY_UNKNOWN');
  assert.equal((await withdraw(a.id)).withdrawn,false);
  assert.equal((await withdraw(b.id)).reason,'sender_incorrect_record');
  assert.equal((await withdraw(b.id)).repeated,true);
  assert.equal((await f.status(a.id)).receipt!==null,true);
  await reject(f.confirm(second),410,'LEASE_INACTIVE');
});

test('case closure and actor suspension affect only corresponding scopes',async t=>{
  const f=await fixture(t);
  const p=await f.rule();
  await f.openCase('case-one','garage');
  await f.openCase('case-two','alternate');
  await f.grant(p,undefined,'case-one');
  await f.grant(p,undefined,'case-two');
  const a=(await f.submit(1)).deliveries[0].id;
  const b=(await f.submit(1,f.sample,'case-two')).deliveries[0].id;
  const leased=await f.offer(a);
  const alternate=await f.offer(b,'alternate');
  const response=await f.request('dealer','cases/case-one/close','POST',{reason:'Finished'});
  assert.deepEqual(response.summary,[{status:'cancelled',count:1}]);
  await reject(f.payload(leased),410,'LEASE_INACTIVE');
  assert.deepEqual((await f.payload(alternate,'alternate')).payload,{model:'sample-bike',fault:'cosmetic'});
  await f.request('admin','actors/alternate/pause','POST',{reason:'Partner closed'});
  await reject(f.confirm(alternate,'alternate'),401,'AUTH_INACTIVE');
  assert.equal((await f.status(b)).reason,'endpoint_paused');
  assert.equal((await f.status(a)).reason,'case_closed');
});

test('release and get queue are idempotent at authorization boundaries',async t=>{
  const f=await fixture(t);
  await f.prepare();
  const id=(await f.submit()).deliveries[0].id;
  const first=await f.offer(id);
  assert.equal((await f.request('garage','queue/'+id+'/release','POST',{lease:first.lease})).status,'queued');
  await reject(f.payload(first),410,'LEASE_INACTIVE');
  const second=await f.offer(id);
  assert.notEqual(first.lease,second.lease);
  await f.payload(second);
  await f.confirm(second);
  assert.deepEqual(await f.getQueue(),[]);
  await reject(f.offer(id),410,'DELIVERY_FINISHED');
});
