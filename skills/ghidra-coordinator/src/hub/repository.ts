// Files of Ghidra repositories and projects on disk, and verified tree copies (#161, docs/HUB.md Moving between hubs).
// Reads Ghidra's own files: item properties (.prp), version history (history.dat) and checkouts (checkout.dat).
import {createHash} from 'node:crypto';
import {createReadStream,createWriteStream} from 'node:fs';
import {lstat,mkdir,readdir,readFile,writeFile} from 'node:fs/promises';
import {dirname,join,relative,sep} from 'node:path';
import {pipeline} from 'node:stream/promises';
import {hubPaths} from '../core/layout.js';
import {invalid} from './settings.js';

/** Ghidra's NamingUtilities.mangle: the directory name of a repository. */
export const mangle=(name:string)=>name.replace(/_/g,'__').replace(/[A-Z]/g,c=>'_'+c.toLowerCase());
export const repositoryDirectory=(dataRoot:string,repository:string)=>join(hubPaths(dataRoot).ghidra,mangle(repository));

export interface DiskCheckout {id:string;user:string;version:number;time:number;project:string;host:string}
export interface DiskItem {path:string;fileId:string;versions:number[];checkouts:DiskCheckout[];data:string}
export interface FileEntry {path:string;size:number;sha256:string}

const decode=(v:string)=>v.replace(/&(lt|gt|quot|apos|amp);/g,(_,e:string)=>({lt:'<',gt:'>',quot:'"',apos:"'",amp:'&'})[e]!);
const encode=(v:string)=>v.replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&apos;'})[c]!);
const missing=(e:unknown)=>(e as NodeJS.ErrnoException).code==='ENOENT';
async function text(path:string){try{return await readFile(path,'utf8');}catch(e){if(missing(e))return;throw e;}}
const attributes=(tag:string)=>Object.fromEntries([...tag.matchAll(/(\w+)="([^"]*)"/g)].map(m=>[m[1]!,decode(m[2]!)]));
/** STATE values of a Ghidra property file (.prp). */
export const properties=(xml:string)=>Object.fromEntries([...xml.matchAll(/<STATE\s[^>]*>/g)].map(m=>attributes(m[0])).map(a=>[a.NAME??'',a.VALUE??'']));
export const checkoutsOf=(xml:string):DiskCheckout[]=>[...xml.matchAll(/<CHECKOUT\s[^>]*>/g)].map(m=>attributes(m[0])).map(a=>{
  const project=a.PROJECT??'';return {id:a.ID??'',user:a.USER??'',version:Number(a.VERSION),time:Number(a.TIME),project,host:project.includes('::')?project.slice(0,project.indexOf('::')):''};
});

/** All files below root, relative with '/', sorted. */
export async function listFiles(root:string,skip:(path:string)=>boolean=()=>false):Promise<string[]>{
  const files:string[]=[];
  async function visit(directory:string){
    let entries;try{entries=await readdir(directory,{withFileTypes:true});}catch(e){if(missing(e)&&directory===root)return;throw e;}
    for(const entry of entries.sort((a,b)=>a.name<b.name?-1:a.name>b.name?1:0)){
      const path=join(directory,entry.name),rel=relative(root,path).split(sep).join('/');
      if(skip(rel))continue;
      if(entry.isDirectory())await visit(path);
      else if(entry.isFile())files.push(rel);
      else invalid('Unexpected special file '+path+'.');
    }
  }
  await visit(root);return files;
}
export async function fileHash(path:string):Promise<FileEntry>{
  const hash=createHash('sha256');let size=0;
  for await(const chunk of createReadStream(path)){hash.update(chunk as Buffer);size+=(chunk as Buffer).length;}
  return {path,size,sha256:hash.digest('hex')};
}
export async function hashTree(root:string,skip?:(path:string)=>boolean):Promise<FileEntry[]>{
  const entries:FileEntry[]=[];
  for(const path of await listFiles(root,skip))entries.push({...await fileHash(join(root,path)),path});
  return entries;
}
/** Copies one file, then re-reads the copy: it must hash like its source. */
export async function copyFileVerified(from:string,to:string):Promise<FileEntry>{
  const hash=createHash('sha256');let size=0;
  await mkdir(dirname(to),{recursive:true});
  const input=createReadStream(from);input.on('data',c=>{hash.update(c as Buffer);size+=(c as Buffer).length;});
  await pipeline(input,createWriteStream(to,{flags:'wx'}));
  const entry={path:to,size,sha256:hash.digest('hex')},copied=await fileHash(to);
  if(copied.sha256!==entry.sha256||copied.size!==size)invalid(`Copy of ${from} does not match its source.`);
  return entry;
}
/** Copies every file below source with copyFileVerified; returns the manifest with relative paths. */
export async function copyTree(source:string,destination:string,skip?:(path:string)=>boolean):Promise<FileEntry[]>{
  const entries:FileEntry[]=[];
  await mkdir(destination,{recursive:true});
  for(const path of await listFiles(source,skip))entries.push({...await copyFileVerified(join(source,path),join(destination,path)),path});
  return entries;
}
/** Differences between a manifest and the files below root (missing, changed and unlisted files). */
export async function verifyTree(root:string,manifest:FileEntry[],skip?:(path:string)=>boolean):Promise<string[]>{
  const actual=new Map((await hashTree(root,skip)).map(e=>[e.path,e])),problems:string[]=[];
  for(const e of manifest){const a=actual.get(e.path);actual.delete(e.path);
    if(!a)problems.push('missing '+e.path);else if(a.sha256!==e.sha256||a.size!==e.size)problems.push('changed '+e.path);}
  for(const path of actual.keys())problems.push('unlisted '+path);
  return problems;
}

/** Items of a Ghidra Server repository directory: path, file id, version numbers and checkouts, read from Ghidra's files. */
export async function scanRepository(root:string):Promise<DiskItem[]>{
  const items:DiskItem[]=[];
  for(const path of await listFiles(root)){
    if(!path.endsWith('.prp'))continue;
    const p=properties((await readFile(join(root,path),'utf8')));
    if(!p.NAME||!p.FILE_ID)continue;
    const data=path.replace(/[^/]+\.prp$/,m=>'~'+m.slice(0,-4)+'.db');
    const history=await text(join(root,data,'history.dat'))??'',checkouts=await text(join(root,data,'checkout.dat'))??'';
    items.push({path:(p.PARENT&&p.PARENT!=='/'?p.PARENT:'')+'/'+p.NAME,fileId:p.FILE_ID,data,
      versions:history.split(/\r?\n/).filter(Boolean).map(l=>Number(l.split(';')[0])).filter(Number.isSafeInteger),checkouts:checkoutsOf(checkouts)});
  }
  return items.sort((a,b)=>a.path<b.path?-1:a.path>b.path?1:0);
}

/** Rewrites checkout owners (and optionally their project paths) in one item's checkout.dat. Returns the rewritten count. */
export async function rewriteCheckouts(root:string,item:DiskItem,change:(c:DiskCheckout)=>{user?:string;project?:string}|undefined):Promise<number>{
  const path=join(root,item.data,'checkout.dat'),xml=await text(path);if(!xml)return 0;
  let count=0;
  const next=xml.replace(/<CHECKOUT\s[^>]*>/g,tag=>{
    const [c]=checkoutsOf(tag),update=c&&change(c);if(!update)return tag;count++;
    let out=tag;
    if(update.user!==undefined)out=out.replace(/USER="[^"]*"/,'USER="'+encode(update.user)+'"');
    if(update.project!==undefined)out=out.replace(/PROJECT="[^"]*"/,'PROJECT="'+encode(update.project)+'"');
    return out;
  });
  if(count)await writeFile(path,next);
  return count;
}
/** Sets one STATE value of a Ghidra property file, e.g. a project's OWNER in `<name>.rep/project.prp`. */
export async function setProperty(path:string,name:string,value:string){
  const xml=await readFile(path,'utf8'),pattern=new RegExp(`(<STATE\\s+NAME="${name}"[^>]*VALUE=")[^"]*(")`);
  if(!pattern.test(xml))invalid(`${path} has no ${name} property.`);
  await writeFile(path,xml.replace(pattern,(_,a:string,b:string)=>a+encode(value)+b));
}
export async function exists(path:string){try{await lstat(path);return true;}catch(e){if(missing(e))return false;throw e;}}
