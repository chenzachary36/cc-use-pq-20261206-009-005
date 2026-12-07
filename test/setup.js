import { generateKeyPairSync,randomBytes } from 'node:crypto';
import { mkdtemp,rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import assert from 'node:assert/strict';
import { start } from '../src/server.js';
import { client } from '../src/client/http.js';
import { buildSubmission,receiver } from '../src/client/workflow.js';
import { inbox } from '../src/client/inbox.js';
import { signature } from '../src/contracts/crypto.js';

export function keys(){
  const {publicKey,privateKey}=generateKeyPairSync('ed25519');
  return {privateKey,publicKey:publicKey.export({type:'spki',format:'der'}).toString('base64url')};
}
export function reject(promise,status,code){
  return assert.rejects(promise,error=>{
    assert.equal(error.status,status);
    assert.equal(error.message,code);
    return true;
  });
}
export async function fixture(t,{leaseMs=1000}={}){
  const root=await mkdtemp(join(tmpdir(),'disclosure-'));
  const location=join(root,'relay.sqlite');
  const master=randomBytes(32).toString('base64url');
  const secret=randomBytes(32).toString('base64url');
  const localKey=randomBytes(32);
  const accounts={admin:{credential:secret}};
  const errors=[];
  let now=1800000000000;
  let server;
  const launch=async()=>{
    server=await start({location,master,secret,clock:()=>now,leaseMs,onError:error=>errors.push(error)});
  };
  await launch();
  t.after(async()=>{
    await server.close();
    await rm(root,{recursive:true,force:true});
    assert.deepEqual(errors,[]);
  });
  const transport=name=>client(server.url,accounts[name].credential);
  const request=(name,path,method,body,headers)=>transport(name).request('/v1/'+path,method,body,headers);
  async function enroll(id,kind,region){
    const endpoint=kind==='dealer'||kind==='partner';
    const material=endpoint?keys():{};
    const input={id,kind,...(region?{region}:{}),...(endpoint?{publicKey:material.publicKey}:{})};
    const result=await request('admin','actors','POST',input);
    accounts[id]={...result,...material};
    return accounts[id];
  }
  await enroll('dealer','dealer','eu-west');
  await enroll('garage','partner','eu-central');
  await enroll('alternate','partner','eu-central');
  await enroll('other-shop','dealer','eu-west');
  await enroll('reviewer-west','approver','eu-west');
  await enroll('reviewer-central','approver','eu-central');
  await enroll('auditor','auditor');
  const reviewer={export:'reviewer-west',import:'reviewer-central'};
  const ruleSide=(side,fields=['model','fault','mileageBand','shopNote'],overrides={})=>
    request(reviewer[side],'policies','POST',{
      side,purpose:'repair',source:'eu-west',target:'eu-central',expectedRevision:0,
      fields,maxSeconds:600,maxDeliveries:8,...overrides
    });
  const rule=async(fields,overrides={})=>({
    export:await ruleSide('export',fields,overrides),
    import:await ruleSide('import',fields,overrides)
  });
  const openCase=(id='case-one',partner='garage',purpose='repair',dealer='dealer')=>
    request(dealer,'cases','POST',{id,partner,purpose,subject:'anonymous-reference'});
  const grantSide=(side,policy,fields=['model','fault'],id='case-one',seconds=120)=>
    request(reviewer[side],'permissions','POST',{case:id,policy:policy.id,fields,seconds});
  const grant=async(policies,fields=['model','fault'],id='case-one',seconds=120)=>({
    export:await grantSide('export',policies.export,fields,id,seconds),
    import:await grantSide('import',policies.import,fields,id,seconds)
  });
  const revoke=(id,side='export',reason='Customer withdrew permission')=>
    request(reviewer[side],'permissions/'+id+'/revoke','POST',{reason});
  const sample={model:'sample-bike',fault:'cosmetic',part:'cover',
    quantity:2,customerRef:'private-code',shopNote:'Sensitive service note',mileageBand:'under-1000'};
  const envelope=(ordinal=1,record=sample,id='case-one',name='dealer')=>
    buildSubmission(accounts[name].privateKey,id,ordinal,record);
  const submit=(ordinal=1,record=sample,id='case-one',name='dealer')=>
    request(name,'submissions','POST',envelope(ordinal,record,id,name));
  const getQueue=(name='garage')=>request(name,'queue');
  const offer=(id,name='garage')=>request(name,'queue/'+id+'/offer','POST');
  const payload=(offer,name='garage')=>request(name,'queue/'+offer.id+'/payload','GET',undefined,{
    'x-relay-lease':offer.lease
  });
  const receipt=(offer,name='garage',overrides={})=>{
    const body={schema:1,delivery:offer.id,lease:offer.lease,recipient:name,
      digest:offer.digest,fields:offer.fields,...overrides};
    return {body,signature:signature(accounts[name].privateKey,'receipt',body)};
  };
  const confirm=(offer,name='garage',overrides={})=>request(name,'receipts','POST',receipt(offer,name,overrides));
  const prepare=async(fields=['model','fault'],limit=8)=>{
    const policies=await rule(['model','fault','mileageBand','shopNote'],{maxDeliveries:limit});
    await openCase();
    const permits=await grant(policies,fields);
    return {policies,permits};
  };
  const status=(id,name='dealer')=>request(name,'deliveries/'+id);
  const history=(name='dealer',id='case-one')=>request(name,'cases/'+id+'/history');
  const local=async(name='garage',transportOverride=transport(name))=>{
    const store=await inbox(join(root,name),localKey);
    return receiver({transport:transportOverride,recipient:name,key:accounts[name].privateKey,
      storage:store,clock:()=>now});
  };
  const logs=async()=>{
    const entries=[];
    let after=0;
    do{
      const page=await request('auditor','audit?after='+after+'&limit=5');
      entries.push(...page.entries);
      after=page.next;
    }while(after!==null);
    return entries;
  };
  return {root,location,master,secret,accounts,localKey,request,transport,enroll,rule,ruleSide,
    openCase,grant,grantSide,revoke,sample,envelope,submit,getQueue,offer,payload,receipt,confirm,
    prepare,status,history,local,logs,
    address:()=>server.url,advance:delta=>{now+=delta;},stop:()=>server.close(),
    async reopen(){await server.close();await launch();}};
}
