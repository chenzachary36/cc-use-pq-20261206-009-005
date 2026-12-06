import { readdirSync } from 'node:fs';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
for(const dir of ['src','test','scripts']){
  for(const file of readdirSync(dir,{recursive:true}).filter(name=>name.endsWith('.js'))){
    const result=spawnSync(process.execPath,['--check',join(dir,file)],{stdio:'inherit'});
    if(result.error) throw result.error;
    if(result.status!==0) process.exit(result.status??1);
  }
}
console.log('JavaScript syntax build completed');
