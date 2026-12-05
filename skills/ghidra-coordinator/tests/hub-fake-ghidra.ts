// Offline Ghidra Server for hub admin tests (#161): repositories are directories in Ghidra's on-disk format
// (item .prp, history.dat, checkout.dat), and every call reads or changes those files as Ghidra would.
import {mkdir,readFile,rm,writeFile} from 'node:fs/promises';
import {join} from 'node:path';
import {GhidraChild,type GhidraChildOptions} from '../src/hub/ghidra.js';
import {hubError} from '../src/hub/settings.js';
import {repositoryDirectory,scanRepository} from '../src/hub/repository.js';

export class DiskGhidra extends GhidraChild {
  up=false;frozen=new Set<string>();history:string[]=[];
  constructor(private readonly options:GhidraChildOptions){super(options);for(const r of options.frozen?.()??[])this.frozen.add(r);}
  override get running(){return this.up;}
  override get pid(){return this.up?4321:undefined;}
  override async ensure(){this.touch();if(!this.runtime)throw hubError('hub.runtime_missing','no runtime');this.up=true;}
  override async stop(){this.up=false;}
  override async call(op:string,args:{repository:string}&Record<string,unknown>):Promise<Record<string,unknown>>{
    await this.ensure();this.history.push(op+' '+args.repository+(args.path?' '+String(args.path):'')+(args.version!==undefined?' v'+String(args.version):''));
    const directory=repositoryDirectory(this.options.dataRoot,args.repository);
    const item=async()=>{const i=(await scanRepository(directory)).find(x=>x.path===args.path);if(!i)throw new Error('no item '+String(args.path));return join(directory,i.data);};
    switch(op){
      case 'create':await mkdir(directory,{recursive:true});await writeFile(join(directory,'userAccess.acl'),';\ninsight-hub=ADMIN\n');return {created:args.repository};
      case 'adopt':await readFile(join(directory,'userAccess.acl')).catch(()=>{throw new Error('no repository directory');});return {adopted:args.repository};
      case 'drop':if(args.delete)await rm(directory,{recursive:true,force:true});return {dropped:args.repository};
      case 'freeze':if(args.frozen)this.frozen.add(args.repository);else this.frozen.delete(args.repository);return {frozen:!!args.frozen};
      case 'inspect':return {items:(await scanRepository(directory)).map(i=>({path:i.path,fileId:i.fileId,checkinActive:false,
        versions:i.versions.map(version=>({version,user:'u',time:0})),checkouts:i.checkouts.map(({id,user,version,time,project})=>({id,user,version,time,project}))}))};
      case 'release':{const data=await item(),file=join(data,'checkout.dat');
        await writeFile(file,(await readFile(file,'utf8')).replace(new RegExp(`\\s*<CHECKOUT ID="${String(args.checkout)}"[^>]*>`),''));return {released:true};}
      case 'deleteItem':{const data=await item();await rm(data,{recursive:true});await rm(data.replace(/~([^\\/]+)\.db$/,'$1.prp'));return {deleted:true};}
      case 'deleteVersion':{const data=await item(),file=join(data,'history.dat');
        await writeFile(file,(await readFile(file,'utf8')).split('\n').filter(l=>l&&!l.startsWith(String(args.version)+';')).map(l=>l+'\n').join(''));return {deleted:true};}
    }
    throw new Error('unknown call '+op);
  }
}

/** Writes one repository item in Ghidra's indexed layout. */
export async function writeItem(repository:string,index:number,path:string,fileId:string,versions:number[],checkouts:{id:string;user:string;version:number;project:string}[]){
  const name='0000000'+index.toString(16),parent=path.slice(0,path.lastIndexOf('/'))||'/',leaf=path.slice(path.lastIndexOf('/')+1);
  await mkdir(join(repository,'00','~'+name+'.db'),{recursive:true});
  await writeFile(join(repository,'userAccess.acl'),';\ninsight-hub=ADMIN\n');
  await writeFile(join(repository,'00',name+'.prp'),`<?xml version="1.0" encoding="UTF-8"?>\n<FILE_INFO>\n    <BASIC_INFO>\n        <STATE NAME="PARENT" TYPE="string" VALUE="${parent}" />\n`+
    `        <STATE NAME="FILE_ID" TYPE="string" VALUE="${fileId}" />\n        <STATE NAME="NAME" TYPE="string" VALUE="${leaf}" />\n    </BASIC_INFO>\n</FILE_INFO>\n`);
  await writeFile(join(repository,'00','~'+name+'.db','history.dat'),versions.map(v=>`${v};alice.HOSTA;${1000+v};v${v}\n`).join(''));
  await writeFile(join(repository,'00','~'+name+'.db','db.'+versions.at(-1)+'.gbf'),'database '+path);
  await writeFile(join(repository,'00','~'+name+'.db','checkout.dat'),`<?xml version="1.0" encoding="UTF-8"?>\n<CHECKOUT_LIST NEXT_ID="9">\n`+
    checkouts.map(c=>`    <CHECKOUT ID="${c.id}" USER="${c.user}" VERSION="${c.version}" TIME="1796390743630" PROJECT="${c.project}" EXCLUSIVE="false" />\n`).join('')+'</CHECKOUT_LIST>\n');
}
