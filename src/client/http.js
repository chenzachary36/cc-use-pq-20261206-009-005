import { requireThat } from '../contracts/errors.js';

export class ResponseError extends Error {
  constructor(status, body) {
    super(body.error ?? 'RELAY_RESPONSE_INVALID');
    this.status=status;
    this.body=body;
  }
}

export function client(url,credential,{timeout=10000}={}) {
  const base=new URL(url);
  requireThat((base.protocol==='https:' || (base.protocol==='http:'&&base.hostname==='127.0.0.1'))&&
    base.pathname==='/'&&!base.username&&!base.password&&!base.hash&&!base.search,
  422,'RELAY_ADDRESS_INVALID');
  requireThat(typeof credential==='string'&&/^[A-Za-z0-9_-]{32,128}$/.test(credential),401,'AUTH_REQUIRED');
  requireThat(Number.isSafeInteger(timeout)&&timeout>=1000&&timeout<=120000,422,'TIMEOUT_INVALID');
  return {
    async request(path,method='GET',body,extra={}) {
      requireThat(/^\/v1\/[a-z0-9/-]+(?:\?[a-z0-9=&]+)?$/.test(path),422,'PATH_INVALID');
      const headers=new Headers(extra);
      headers.set('authorization','Bearer '+credential);
      if(body!==undefined) headers.set('content-type','application/json');
      const result=await fetch(new URL(path,base),{
        method,headers,body:body===undefined?undefined:JSON.stringify(body),
        redirect:'error',signal:AbortSignal.timeout(timeout)
      });
      requireThat(result.headers.get('content-type')?.startsWith('application/json'),502,'RELAY_RESPONSE_INVALID');
      const stream=result.body.getReader();
      const chunks=[];
      let size=0;
      try{
        for(;;){
          const {value,done}=await stream.read();
          if(done)break;
          size+=value.length;
          requireThat(size<=262144,502,'RESPONSE_TOO_LARGE');
          chunks.push(Buffer.from(value));
        }
      }catch(error){
        await stream.cancel().catch(()=>{});
        throw error;
      }finally{
        stream.releaseLock();
      }
      let parsed;
      try{
        parsed=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(chunks)));
      }catch{
        requireThat(false,502,'RELAY_RESPONSE_INVALID');
      }
      if(!result.ok)throw new ResponseError(result.status,parsed);
      return parsed;
    }
  };
}
