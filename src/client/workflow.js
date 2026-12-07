import { canonical, hashObject, signature } from '../contracts/crypto.js';
import { digest, distinct, requireThat, sequence, token, whole } from '../contracts/errors.js';
import { parseRecord } from '../contracts/fields.js';

function sameFields(a,b){
  return canonical([...a].sort())===canonical([...b].sort());
}

export function buildSubmission(key,caseId,ordinal,record){
  token(caseId,'case');
  whole(ordinal,'ordinal',1);
  const body={schema:1,case:caseId,ordinal,record:parseRecord(record)};
  return {body,signature:signature(key,'submission',body)};
}

function validatePermissions(value){
  requireThat(value&&typeof value==='object'&&!Array.isArray(value),502,'PERMISSIONS_BINDING_MISMATCH');
  digest(value.export,'permission');
  digest(value.import,'permission');
  return value;
}

function validateOffer(value,id,clock){
  requireThat(value.id===id,502,'OFFER_ID_MISMATCH');
  token(value.case,'case');
  whole(value.ordinal,'ordinal',1);
  digest(value.lease,'lease');
  digest(value.digest,'digest');
  validatePermissions(value.permissions);
  whole(value.expiresAt,'expiresAt');
  requireThat(value.expiresAt>clock(),410,'OFFER_EXPIRED_LOCALLY');
  sequence(value.fields,'fields',1,8);
  distinct(value.fields,'fields');
  return value;
}

function validatePayload(value,offer){
  requireThat(value.id===offer.id&&value.lease===offer.lease&&value.digest===offer.digest&&
    value.case===offer.case&&value.ordinal===offer.ordinal,
    502,'PAYLOAD_BINDING_MISMATCH');
  const permissions=validatePermissions(value.permissions);
  requireThat(permissions.export===offer.permissions.export&&
    permissions.import===offer.permissions.import,502,'PAYLOAD_BINDING_MISMATCH');
  const payload=parseRecord(value.payload);
  requireThat(sameFields(value.fields,offer.fields)&&sameFields(Object.keys(payload),offer.fields),
    502,'PAYLOAD_FIELD_MISMATCH');
  return payload;
}

export function receiver({transport,recipient,key,storage,clock=Date.now}){
  token(recipient,'recipient');
  const inflight=new Set();
  async function finish(id,entry){
    const result=await transport.request('/v1/receipts','POST',entry.envelope);
    requireThat(result.delivery===id&&result.status==='confirmed'&&
      result.digest===hashObject(entry.envelope.body),502,'RECEIPT_BINDING_MISMATCH');
    const saved=await storage.confirm(id,result);
    return {delivery:id,confirmation:saved.confirmation,
      fields:saved.envelope.body.fields,duplicate:result.repeated};
  }
  async function receive(id){
    const saved=await storage.read(id);
    if(saved?.confirmation)return {
      delivery:id,confirmation:saved.confirmation,fields:saved.envelope.body.fields,duplicate:true
    };
    if(saved){
      try{
        return await finish(id,saved);
      }catch(error){
        if(error.status!==410)throw error;
      }
    }
    const offer=validateOffer(await transport.request('/v1/queue/'+id+'/offer','POST'),id,clock);
    const value=await transport.request('/v1/queue/'+id+'/payload','GET',undefined,{'x-relay-lease':offer.lease});
    const payload=validatePayload(value,offer);
    const body={
      schema:1,delivery:id,lease:offer.lease,recipient,digest:offer.digest,fields:[...offer.fields].sort()
    };
    const entry=await storage.prepare(id,{payload,envelope:{body,signature:signature(key,'receipt',body)},
      permissions:offer.permissions,case:offer.case,ordinal:offer.ordinal,confirmation:null});
    return finish(id,entry);
  }
  return {
    async receive(id) {
      digest(id,'delivery');
      requireThat(!inflight.has(id),409,'RECEIVE_IN_PROGRESS');
      inflight.add(id);
      try{
        return await receive(id);
      }finally{
        inflight.delete(id);
      }
    },
    async queue(limit=50){
      whole(limit,'limit',1,100);
      return transport.request('/v1/queue?limit='+limit);
    },
    async stored(id){
      const entry=await storage.read(digest(id,'delivery'));
      requireThat(entry?.confirmation,409,'NOT_CONFIRMED');
      return {
        id,case:entry.case,ordinal:entry.ordinal,permissions:entry.permissions,
        confirmation:entry.confirmation,payload:entry.payload
      };
    }
  };
}
