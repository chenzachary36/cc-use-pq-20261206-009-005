import { mkdir,lstat,readFile,open,rename,unlink } from 'node:fs/promises';
import { join } from 'node:path';
import { randomId,seal,unseal,hashObject } from '../contracts/crypto.js';
import { digest,requireThat } from '../contracts/errors.js';

async function syncDir(path) {
  const handle=await open(path,'r');
  try{
    await handle.sync();
  }finally{
    await handle.close();
  }
}
async function readEntry(file,key,id) {
  let stat;
  try{
    stat=await lstat(file);
  }catch(error){
    if(error.code==='ENOENT')return null;
    throw error;
  }
  requireThat(stat.isFile()&&stat.size<=262144,409,'INBOX_RECORD_INVALID');
  return unseal(key,'inbox/'+id,await readFile(file,'utf8'));
}
export async function inbox(root,key) {
  await mkdir(root,{recursive:true,mode:0o700});
  const stat=await lstat(root);
  requireThat(stat.isDirectory()&&(stat.mode&0o077)===0,409,'INBOX_DIRECTORY_UNSAFE');
  async function atomicWrite(id,entry) {
    const temporary=join(root,'.pending-'+randomId());
    const file=join(root,digest(id,'delivery')+'.record');
    try{
      const handle=await open(temporary,'wx',0o600);
      try{
        await handle.writeFile(seal(key,'inbox/'+id,entry));
        await handle.sync();
      }finally{
        await handle.close();
      }
      await rename(temporary,file);
      await syncDir(root);
    }finally{
      await unlink(temporary).catch(error=>{
        if(error.code!=='ENOENT')throw error;
      });
    }
  }
  return {
    async read(id){
      return readEntry(join(root,digest(id,'delivery')+'.record'),key,id);
    },
    async prepare(id,entry){
      const previous=await this.read(id);
      if(previous){
        requireThat(previous.envelope.body.digest===entry.envelope.body.digest&&
          hashObject(previous.payload)===hashObject(entry.payload),409,'INBOX_CONTENT_CHANGED');
        if(previous.confirmation) return previous;
      }
      await atomicWrite(id,entry);
      return entry;
    },
    async confirm(id,receipt){
      const previous=await this.read(id);
      requireThat(previous&&receipt.delivery===id&&
        receipt.digest===hashObject(previous.envelope.body),409,'CONFIRMATION_MISMATCH');
      if(previous.confirmation){
        requireThat(previous.confirmation.digest===receipt.digest&&
          previous.confirmation.acceptedAt===receipt.acceptedAt,409,'CONFIRMATION_CHANGED');
        return previous;
      }
      const entry={...previous,confirmation:{digest:receipt.digest,acceptedAt:receipt.acceptedAt}};
      await atomicWrite(id,entry);
      return entry;
    }
  };
}
