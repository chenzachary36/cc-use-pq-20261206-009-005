import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile,writeFile,stat,mkdir } from 'node:fs/promises';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { fixture,reject } from './setup.js';
import { start } from '../src/server.js';
import { inbox } from '../src/client/inbox.js';
import { client } from '../src/client/http.js';
import { seal,unseal,hashObject } from '../src/contracts/crypto.js';

test('receiver persists only approved fields and recovers a lost confirmation response',async t=>{
  const f=await fixture(t);
  await f.prepare();
  const id=(await f.submit()).deliveries[0].id;
  const real=f.transport('garage');
  const delayed={
    async request(path,method,body,headers){
      const response=await real.request(path,method,body,headers);
      if(path==='/v1/receipts')throw new Error('Response interrupted');
      return response;
    }
  };
  const receiver=await f.local('garage',delayed);
  await assert.rejects(receiver.receive(id),/Response interrupted/);
  const entry=join(f.root,'garage',id+'.record');
  const ciphertext=await readFile(entry,'utf8');
  assert.equal(ciphertext.includes('sample-bike'),false);
  assert.equal((await stat(entry)).mode&0o777,0o600);
  const stored=unseal(f.localKey,'inbox/'+id,ciphertext);
  assert.equal(stored.confirmation,null);
  assert.deepEqual(stored.payload,{fault:'cosmetic',model:'sample-bike'});
  assert.equal((await f.status(id)).status,'confirmed');
  await f.reopen();
  const live=await f.local();
  const result=await live.receive(id);
  assert.equal(result.duplicate,true);
  assert.equal((await live.stored(id)).confirmation.digest,result.confirmation.digest);
  assert.equal((await f.logs()).filter(row=>row.kind==='delivery.confirmed').length,1);
  const again=await live.receive(id);
  assert.equal(again.duplicate,true);
  assert.deepEqual((await live.stored(id)).payload,stored.payload);
});

test('unconfirmed local evidence can renew a lease without changing received data',async t=>{
  const f=await fixture(t);
  await f.prepare();
  const id=(await f.submit()).deliveries[0].id;
  const real=f.transport('garage');
  const interrupted={
    async request(path,method,body,headers){
      if(path==='/v1/receipts')throw new Error('Lost link before receipt');
      return real.request(path,method,body,headers);
    }
  };
  await assert.rejects((await f.local('garage',interrupted)).receive(id),/Lost link/);
  const file=join(f.root,'garage',id+'.record');
  const pending=unseal(f.localKey,'inbox/'+id,await readFile(file,'utf8'));
  assert.equal(pending.confirmation,null);
  assert.equal((await f.status(id)).status,'leased');
  f.advance(1000);
  const live=await f.local();
  const result=await live.receive(id);
  const final=unseal(f.localKey,'inbox/'+id,await readFile(file,'utf8'));
  assert.notEqual(final.envelope.body.lease,pending.envelope.body.lease);
  assert.equal(final.envelope.body.digest,pending.envelope.body.digest);
  assert.deepEqual(final.payload,pending.payload);
  assert.equal(result.confirmation.digest,hashObject(final.envelope.body));
});

test('locally prepared data with expired permission cannot be reconfirmed',async t=>{
  const f=await fixture(t);
  const {permits}=await f.prepare();
  const id=(await f.submit()).deliveries[0].id;
  const real=f.transport('garage');
  const interrupted={
    async request(path,method,body,headers){
      if(path==='/v1/receipts')throw new Error('Disconnected');
      return real.request(path,method,body,headers);
    }
  };
  await assert.rejects((await f.local('garage',interrupted)).receive(id),/Disconnected/);
  await f.revoke(permits.export.id,'export');
  const live=await f.local();
  await reject(live.receive(id),410,'DELIVERY_FINISHED');
  await reject(live.stored(id),409,'NOT_CONFIRMED');
  const response=await f.status(id);
  assert.equal(response.status,'cancelled');
  assert.equal(response.receipt,null);
  assert.ok(response.responsePreparedAt);
});

test('recipient verifies message binding and field contract before writing a local record',async t=>{
  const f=await fixture(t);
  await f.prepare();
  const id=(await f.submit()).deliveries[0].id;
  const real=f.transport('garage');
  const mismatched={
    async request(path,method,body,headers){
      const response=await real.request(path,method,body,headers);
      if(path.endsWith('/payload'))return {...response,payload:{...response.payload,shopNote:'unexpected'}};
      return response;
    }
  };
  const local=await f.local('garage',mismatched);
  await reject(local.receive(id),502,'PAYLOAD_FIELD_MISMATCH');
  await reject(local.stored(id),409,'NOT_CONFIRMED');
  assert.equal((await f.status(id)).status,'leased');
  assert.equal((await f.status(id)).receipt,null);
  const proper=await f.local();
  assert.equal((await proper.receive(id)).delivery,id);
});

test('encryption binds the scope and inbox directory permission is enforced',async t=>{
  const f=await fixture(t);
  const key=randomBytes(32);
  const value={model:'safe-model'};
  const ciphertext=seal(key,'record/a',value);
  assert.deepEqual(unseal(key,'record/a',ciphertext),value);
  assert.throws(()=>unseal(key,'record/b',ciphertext),/STORED_CONTENT_UNVERIFIED/);
  assert.notEqual(seal(key,'record/a',value),ciphertext);
  const directory=join(f.root,'public-cache');
  await mkdir(directory,{mode:0o755});
  await reject(inbox(directory,key),409,'INBOX_DIRECTORY_UNSAFE');
  assert.throws(()=>client('http://public.example',f.secret),/RELAY_ADDRESS_INVALID/);
});

test('integrity inspection reconciles case, permission, encrypted payload and signed receipts across restart',async t=>{
  const f=await fixture(t);
  const p=await f.rule();
  const old=await f.openCase().then(()=>f.grant(p,['model','fault','shopNote']));
  const first=await f.submit();
  const second=await f.submit(2);
  const received=await f.offer(first.deliveries[0].id);
  await f.payload(received);
  await f.confirm(received);
  await f.revoke(old.export.id,'export');
  const fresh=await f.grantSide('export',p.export);
  const newDelivery=await f.request('dealer','submissions/'+second.id+'/reissue','POST',{
    exportPermission:fresh.id,importPermission:old.import.id
  });
  await (await f.local()).receive(newDelivery.id);
  const before=await f.request('auditor','integrity');
  assert.deepEqual(before.store,{cases:1,submissions:2,deliveries:3,receipts:2});
  await f.reopen();
  assert.deepEqual(await f.request('auditor','integrity'),before);
  const records=await f.history();
  assert.equal(records.entries[0].deliveries[0].status,'confirmed');
  assert.deepEqual(records.entries[1].deliveries.map(item=>item.status).sort(),['cancelled','confirmed']);
  const headers=await f.request('auditor','audit/verify');
  assert.equal(headers.seq,(await f.logs()).length);
  assert.equal(JSON.stringify(await f.logs()).includes(f.sample.shopNote),false);
  assert.equal(JSON.stringify(await f.logs()).includes(f.accounts.garage.credential),false);
});

test('encrypted storage does not reveal record values and refuses reopening with a different key',async t=>{
  const f=await fixture(t);
  await f.prepare();
  const id=(await f.submit()).deliveries[0].id;
  await (await f.local()).receive(id);
  await f.stop();
  const bytes=await readFile(f.location);
  assert.equal(bytes.includes(Buffer.from(f.sample.shopNote)),false);
  assert.equal(bytes.includes(Buffer.from(f.sample.customerRef)),false);
  await reject(start({location:f.location,master:randomBytes(32).toString('base64url'),secret:f.secret}),
    500,'MASTER_KEY_MISMATCH');
  await f.reopen();
  assert.equal((await f.status(id)).status,'confirmed');
});

test('audit verifier rejects corrupt persisted evidence and service re-open refuses it',async t=>{
  const f=await fixture(t);
  await f.prepare();
  await f.submit();
  await f.stop();
  const db=new DatabaseSync(f.location);
  try{
    const row=db.prepare('SELECT seq FROM audit ORDER BY seq DESC LIMIT 1').get();
    db.prepare('UPDATE audit SET details=? WHERE seq=?').run('{"incomplete":true}',row.seq);
  }finally{
    db.close();
  }
  await reject(start({location:f.location,master:f.master,secret:f.secret}),500,'AUDIT_CHAIN_UNVERIFIED');
});
