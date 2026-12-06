import { readFile } from 'node:fs/promises';
import { createPrivateKey } from 'node:crypto';
import { dirname,resolve } from 'node:path';
import { client } from './http.js';
import { receiver,buildSubmission } from './workflow.js';
import { inbox } from './inbox.js';
import { encryptionKey } from '../contracts/crypto.js';
import { object,requireThat,token,enumeration } from '../contracts/errors.js';

async function main(){
  const [configPath,action,...args]=process.argv.slice(2);
  requireThat(configPath&&action,400,'CONFIG_ACTION_REQUIRED');
  const config=JSON.parse(await readFile(configPath,'utf8'));
  object(config,['address','actor','privateKeyPath'],['inbox']);
  token(config.actor,'actor');
  const base=dirname(resolve(configPath));
  const key=createPrivateKey(await readFile(resolve(base,config.privateKeyPath)));
  requireThat(key.asymmetricKeyType==='ed25519',422,'PRIVATE_KEY_INVALID');
  const transport=client(config.address,process.env.RELAY_ACTOR_TOKEN);
  let result;
  if(action==='submit'){
    requireThat(args.length===3,400,'SUBMISSION_ARGUMENTS_INVALID');
    const [caseId,ordinal,file]=args;
    requireThat(/^[1-9]\d*$/.test(ordinal),422,'ORDINAL_INVALID');
    const record=JSON.parse(await readFile(resolve(file),'utf8'));
    result=await transport.request('/v1/submissions','POST',buildSubmission(key,caseId,Number(ordinal),record));
  }else{
    enumeration(action,['queue','receive','stored'],'action');
    requireThat(config.inbox,400,'INBOX_REQUIRED');
    const store=await inbox(resolve(base,config.inbox),encryptionKey(process.env.RELAY_INBOX_KEY));
    const service=receiver({transport,recipient:config.actor,key,storage:store});
    if(action==='queue'){
      requireThat(args.length===0,400,'QUEUE_ARGUMENTS_INVALID');
      result=await service.queue();
    }else{
      requireThat(args.length===1,400,'DELIVERY_ARGUMENTS_INVALID');
      result=await service[action](args[0]);
    }
  }
  console.log(JSON.stringify(result,null,2));
}
main().catch(error=>{
  console.error(error.message);
  process.exitCode=1;
});
