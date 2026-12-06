import { createServer } from 'node:http';
import { once } from 'node:events';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { database } from './storage/database.js';
import { inspectStore } from './storage/integrity.js';
import { verifyAudit } from './storage/audit.js';
import { bootstrap, authenticate } from './policy/actors.js';
import { routes } from './routes.js';
import { encryptionKey } from './contracts/crypto.js';
import { Problem, requireThat, whole } from './contracts/errors.js';
import { cancelInactive } from './queue/outbox.js';

const maxBody=32768;
function bearer(req) {
  const value=req.headers.authorization;
  return typeof value==='string'? /^Bearer ([A-Za-z0-9_-]+)$/.exec(value)?.[1]:null;
}
async function readBody(req,needed) {
  if(!needed){
    requireThat(!req.headers['transfer-encoding'] &&
      (!req.headers['content-length']||req.headers['content-length']==='0'),400,'BODY_UNEXPECTED');
    return;
  }
  requireThat(req.headers['content-type']?.split(';')[0].trim()==='application/json' &&
    req.headers['content-encoding']===undefined,415,'CONTENT_TYPE_UNSUPPORTED');
  const length=req.headers['content-length'];
  requireThat(length===undefined||(/^\d+$/.test(length)&&Number(length)<=maxBody),413,'BODY_TOO_LARGE');
  const chunks=[];
  let size=0;
  for await(const chunk of req){
    size+=chunk.length;
    requireThat(size<=maxBody,413,'BODY_TOO_LARGE');
    chunks.push(chunk);
  }
  try {
    return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(chunks)));
  } catch {
    throw new Problem(400,'JSON_INVALID');
  }
}
function json(res,status,value,additional={}){
  const data=JSON.stringify(value);
  res.writeHead(status,{'content-type':'application/json; charset=utf-8',
    'content-length':Buffer.byteLength(data),'cache-control':'no-store',
    'x-content-type-options':'nosniff',...additional});
  res.end(data);
}
function routeFor(all,req) {
  requireThat(typeof req.url==='string'&&req.url.length<=1024&&
    /^\/v1\/[a-z0-9/-]+(?:\?[a-z0-9=&]+)?$/.test(req.url),404,'ROUTE_UNKNOWN');
  const url=new URL(req.url,'http://relay.local');
  const matched=[];
  for(const route of all){
    const match=route.path.exec(url.pathname);
    if(match) matched.push({route,args:match.slice(1),url});
  }
  requireThat(matched.length>0,404,'ROUTE_UNKNOWN');
  const result=matched.find(item=>item.route.method===req.method);
  requireThat(result,405,'METHOD_DENIED',{allowed:matched.map(item=>item.route.method)});
  requireThat(result.route.query||url.search==='',400,'QUERY_UNEXPECTED');
  return result;
}
export async function start({location,master,secret,port=0,clock=Date.now,
  leaseMs=30000,onError=console.error}) {
  const key=encryptionKey(master);
  whole(port,'port',0,65535);
  whole(leaseMs,'leaseMs',1000,900000);
  const db=database(location,key);
  try{
    db.atomic(()=>{
      verifyAudit(db);
      inspectStore(db);
      bootstrap(db,secret,clock());
      cancelInactive(db,clock());
    });
    const all=routes(db,leaseMs);
    const server=createServer({headersTimeout:10000,requestTimeout:15000,
      keepAliveTimeout:4000,maxHeaderSize:8192},async(req,res)=>{
      try{
        const {route,args,url}=routeFor(all,req);
        const credential=bearer(req);
        authenticate(db,credential,route.roles);
        const body=await readBody(req,route.body);
        const at=clock();
        db.atomic(()=>cancelInactive(db,at));
        const result=db.atomic(()=>{
          const actor=authenticate(db,credential,route.roles);
          const value=route.handle({actor,args,url,body,at,headers:req.headers});
          if(route.reconcile) cancelInactive(db,at,actor.id);
          return value;
        });
        json(res,200,result);
      } catch(error){
        if(res.destroyed || req.aborted)return;
        req.resume();
        if(error instanceof Problem){
          const headers={connection:'close'};
          if(error.status===401) headers['www-authenticate']='Bearer realm="service-disclosure"';
          if(error.status===405) headers.allow=error.detail.allowed.join(', ');
          json(res,error.status,{error:error.code,...error.detail},headers);
        }else{
          onError(error);
          json(res,500,{error:'INTERNAL_FAILURE'},{connection:'close'});
        }
      }
    });
    server.listen(port,'127.0.0.1');
    await once(server,'listening');
    let stopped;
    return {url:'http://127.0.0.1:'+server.address().port,
      close(){
        stopped??=new Promise((done,fail)=>server.close(error=>error?fail(error):done()))
          .finally(()=>db.close());
        return stopped;
      }};
  }catch(error){
    db.close();
    throw error;
  }
}
async function main(){
  const service=await start({
    location:resolve(process.env.RELAY_DB??'relay.sqlite'),
    master:process.env.RELAY_MASTER_KEY,secret:process.env.RELAY_ADMIN_TOKEN,
    port:Number(process.env.RELAY_PORT??8080)
  });
  console.log(service.url);
  const close=()=>service.close().catch(error=>{console.error(error.message);process.exitCode=1;});
  process.once('SIGTERM',close);
  process.once('SIGINT',close);
}
if(process.argv[1]&&import.meta.url===pathToFileURL(resolve(process.argv[1])).href){
  main().catch(error=>{console.error(error.message);process.exitCode=1;});
}
