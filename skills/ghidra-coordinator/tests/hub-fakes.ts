// In-memory fakes of the hub and native contracts for offline tests (#161).
import {createHash} from 'node:crypto';
import {copyFile,mkdir,readFile,rm,writeFile} from 'node:fs/promises';
import {dirname,join} from 'node:path';
import type {GhidraEndpoint,HubClient,HubProject,HubProjectChange,HubStatus,HubTarget,HubTargetChange} from '../src/hub/contract.js';
import type {CheckoutStatus,NativeConflict,NativeGhidra,NativeWorker,RepositoryRef,WorkingCopy} from '../src/native/contract.js';

const now=()=>new Date().toISOString();
const sha=(value:string|Buffer)=>createHash('sha256').update(value).digest('hex');

export class FakeHub implements HubClient {
  readonly blobs=new Map<string,Buffer>();
  readonly projectsByName=new Map<string,HubProject>();
  readonly targetsByProject=new Map<string,HubTarget[]>();
  available=true;
  constructor(readonly client='tester.HOST',readonly fingerprint='fp-1'){}
  private check(){if(!this.available)throw Object.assign(new Error('hub unavailable'),{code:'hub.unavailable'});}
  async status():Promise<HubStatus>{this.check();return {hubId:'hub-1',version:'test',apiVersion:1,dataRoot:'/hub',pid:1,listen:'127.0.0.1',port:13100,waitingForAddress:false,ghidra:{running:true,host:'127.0.0.1',port:13101,runtimeFingerprint:this.fingerprint}};}
  async ensureGhidra(fp:string):Promise<GhidraEndpoint>{this.check();if(fp!==this.fingerprint)throw Object.assign(new Error('runtime mismatch'),{code:'hub.runtime_mismatch'});return {host:'127.0.0.1',port:13101,runtimeFingerprint:fp};}
  async projects(){this.check();return [...this.projectsByName.values()];}
  async project(name:string){this.check();let p=this.projectsByName.get(name);
    if(!p){const id=sha('project:'+name).slice(0,32);p={id,name,repository:'insight_'+id,createdAt:now(),description:null,tags:[]};this.projectsByName.set(name,p);this.targetsByProject.set(id,[]);}return p;}
  async updateProject(projectId:string,change:HubProjectChange){
    const p=[...this.projectsByName.values()].find(x=>x.id===projectId);if(!p)throw Object.assign(new Error('project not found'),{code:'hub.not_found'});
    if('description' in change)p.description=change.description?.trim()||null;
    const tags=new Set(p.tags);for(const g of change.addTags??[])tags.add(g.trim().toLowerCase());for(const g of change.removeTags??[])tags.delete(g.trim().toLowerCase());
    p.tags=[...tags].sort();return {...p,tags:[...p.tags]};}
  async targets(projectId:string){this.check();return [...(this.targetsByProject.get(projectId)??[])];}
  async target(projectId:string,targetId:string){const t=(await this.targets(projectId)).find(x=>x.id===targetId);if(!t)throw Object.assign(new Error('target not found'),{code:'hub.not_found'});return t;}
  async registerTarget(projectId:string,input:{sha256:string;name:string;size?:number}){this.check();
    const blob=this.blobs.get(input.sha256);if(!blob)throw Object.assign(new Error('blob absent'),{code:'hub.invalid'});
    const list=this.targetsByProject.get(projectId)!;
    const alsoIn=[...this.projectsByName.values()].filter(p=>p.id!==projectId&&this.targetsByProject.get(p.id)?.some(t=>t.sha256===input.sha256)).map(p=>p.name).sort();
    const existing=list.find(t=>t.sha256===input.sha256);if(existing)return {target:existing,created:false,alsoIn};
    const target:HubTarget={id:'t_'+sha(projectId+':'+input.sha256).slice(0,32),projectId,sha256:input.sha256,name:input.name,size:blob.length,createdAt:now(),createdBy:this.client,versionLabel:null,tags:[]};
    list.push(target);return {target,created:true,alsoIn};}
  async updateTarget(projectId:string,targetId:string,change:HubTargetChange){
    const t=await this.target(projectId,targetId);
    if('versionLabel' in change)t.versionLabel=change.versionLabel?.trim()||null;
    const tags=new Set(t.tags);for(const g of change.addTags??[])tags.add(g.trim().toLowerCase());for(const g of change.removeTags??[])tags.delete(g.trim().toLowerCase());
    t.tags=[...tags].sort();return {...t,tags:[...t.tags]};}
  async hasBlob(s:string){this.check();return this.blobs.has(s);}
  async putBlob(s:string,file:string){this.check();if(this.blobs.has(s))return false;
    const bytes=await readFile(file);if(sha(bytes)!==s)throw Object.assign(new Error('hash mismatch'),{code:'hub.invalid'});this.blobs.set(s,bytes);return true;}
  async getBlob(s:string,destination:string){this.check();const bytes=this.blobs.get(s);if(!bytes)throw Object.assign(new Error('blob not found'),{code:'hub.not_found'});await mkdir(dirname(destination),{recursive:true});await writeFile(destination,bytes);}
}

interface Item {versions:Record<string,string>[]}
interface Copy {base:number;fields:Record<string,string>;modified:boolean}
/**
 * Programs are flat string maps. A checkin merges field-by-field: a field changed both locally and on the
 * server since the base, to different values, is a conflict.
 */
export class FakeNative implements NativeGhidra {
  readonly items=new Map<string,Item>();
  readonly copies=new Map<string,Copy>();
  readonly workers=new Map<string,FakeWorker>();
  private key(r:RepositoryRef,path:string){return r.repository+path;}
  async exists(r:RepositoryRef,path:string){return this.items.has(this.key(r,path));}
  async importPublish(input:{repository:RepositoryRef;file:string;programPath:string;name:string;analysis:boolean}){
    const key=this.key(input.repository,input.programPath),existing=this.items.get(key);
    if(existing)return {state:'exists' as const,version:existing.versions.length};
    this.items.set(key,{versions:[{name:input.name,analysis:String(input.analysis)}]});return {state:'published' as const,version:1};}
  private item(r:RepositoryRef,copy:WorkingCopy){const item=this.items.get(this.key(r,copy.programPath));if(!item)throw Object.assign(new Error('program absent'),{code:'native.not_found'});return item;}
  private view(r:RepositoryRef,copy:WorkingCopy):CheckoutStatus{const c=this.copies.get(copy.root),item=this.item(r,copy);
    return c?{checkedOut:true,version:c.base,latestVersion:item.versions.length,modified:c.modified,checkoutId:'1'}:{checkedOut:false,version:0,latestVersion:item.versions.length,modified:false,checkoutId:null};}
  /** Like the real layer: a running worker holds the copy's project lock. */
  async checkout(r:RepositoryRef,copy:WorkingCopy){this.idle(copy);const item=this.item(r,copy);
    if(!this.copies.has(copy.root)){this.checkouts++;await mkdir(copy.root,{recursive:true});this.copies.set(copy.root,{base:item.versions.length,fields:{...item.versions.at(-1)!},modified:false});}
    return this.view(r,copy);}
  async status(r:RepositoryRef,copy:WorkingCopy){return this.view(r,copy);}
  /** Workers publish and update on their open program (like the real worker); `workerReopen` makes them decline. */
  workerOps=false;workerReopen=false;
  readonly workerCalls:string[]=[];
  async startWorker(copy:WorkingCopy){this.idle(copy);
    const c=this.copies.get(copy.root);if(!c)throw new Error('no checkout');
    const w=new FakeWorker(c,()=>{if(this.workers.get(copy.root)===w)this.workers.delete(copy.root);});this.workers.set(copy.root,w);
    if(this.workerOps){
      w.checkin=async(ref)=>{this.workerCalls.push('checkin');return this.workerReopen?undefined:this.publish(ref,copy);};
      w.update=async(ref)=>{this.workerCalls.push('update');return this.workerReopen?undefined:this.pull(ref,copy);};
    }
    return w;}
  private idle(copy:WorkingCopy){if(this.workers.has(copy.root))throw Object.assign(new Error('A worker is running on this working copy; stop it first.'),{code:'native.busy'});}
  async checkin(r:RepositoryRef,copy:WorkingCopy,_comment:string):Promise<{state:'published'|'unchanged';version:number}|NativeConflict>{
    this.idle(copy);return this.publish(r,copy);}
  private publish(r:RepositoryRef,copy:WorkingCopy):{state:'published'|'unchanged';version:number}|NativeConflict{
    const c=this.copies.get(copy.root)!,item=this.item(r,copy);if(!c.modified)return {state:'unchanged',version:c.base};
    const merged=this.merge(c,item);if('state' in merged)return merged;item.versions.push(merged.fields);c.base=item.versions.length;c.fields={...merged.fields};c.modified=false;
    return {state:'published',version:item.versions.length};}
  async update(r:RepositoryRef,copy:WorkingCopy):Promise<{state:'updated'|'current';version:number}|NativeConflict>{
    this.idle(copy);return this.pull(r,copy);}
  private pull(r:RepositoryRef,copy:WorkingCopy):{state:'updated'|'current';version:number}|NativeConflict{
    const c=this.copies.get(copy.root)!,item=this.item(r,copy);if(c.base===item.versions.length)return {state:'current',version:c.base};
    const merged=this.merge(c,item);if('state' in merged)return merged;c.fields=merged.fields;c.base=item.versions.length;return {state:'updated',version:c.base};}
  private merge(c:Copy,item:Item):{fields:Record<string,string>}|NativeConflict{
    const base=item.versions[c.base-1]!,latest=item.versions.at(-1)!,fields={...latest};let conflicts=0;
    for(const [k,v] of Object.entries(c.fields)){if(v===base[k])continue;if(latest[k]!==base[k]&&latest[k]!==v)conflicts++;else fields[k]=v;}
    return conflicts?{state:'conflict',conflicts,summary:conflicts+' conflicting field(s)'}:{fields};}
  /** Checkouts made (a pooled copy handed to another session makes none). */
  checkouts=0;
  async adopt(r:RepositoryRef,copy:WorkingCopy){this.idle(copy);const c=this.copies.get(copy.root);
    if(!c)throw Object.assign(new Error('The working copy has no checkout yet'),{code:'native.not_found'});
    if(c.modified)throw Object.assign(new Error('The working copy has unpublished changes'),{code:'native.modified'});
    this.pull(r,copy);return this.view(r,copy);}
  async discard(r:RepositoryRef,copy:WorkingCopy){this.idle(copy);this.copies.delete(copy.root);return this.checkout(r,copy);}
  async release(_r:RepositoryRef,copy:WorkingCopy,force:boolean,preview=false){this.idle(copy);const c=this.copies.get(copy.root);
    if(c?.modified&&!force)throw Object.assign(new Error('working copy has unpublished changes'),{code:'native.modified'});
    if(preview)return {modified:c?.modified===true};
    this.copies.delete(copy.root);await rm(copy.root,{recursive:true,force:true});return {modified:c?.modified===true};}
}

export class FakeWorker implements NativeWorker {
  pid=4242;
  private alive=true;
  private exit!:()=>void;
  readonly exited=new Promise<void>(resolve=>{this.exit=resolve;});
  analyze?:NativeWorker['analyze'];
  checkin?:NativeWorker['checkin'];
  update?:NativeWorker['update'];
  constructor(private readonly copy:Copy,private readonly stopped:()=>void){}
  private readonly hanging:((error:Error)=>void)[]=[];
  /** The worker process dies on its own: requests fail, the layer forgets it and `exited` resolves. */
  crash(){this.alive=false;for(const reject of this.hanging.splice(0))reject(Object.assign(new Error('The worker exited before answering.'),{code:'native.failed'}));this.stopped();this.exit();}
  async kill(){this.crash();}
  private check(){if(!this.alive)throw Object.assign(new Error('The worker has stopped.'),{code:'native.failed'});}
  /** POST /set {field,value} edits; GET /get {field} reads. */
  async request(method:'GET'|'POST',path:string,p:Record<string,unknown>){
    this.check();
    if(method==='POST'&&path==='/set'){this.copy.fields[String(p.field)]=String(p.value);this.copy.modified=true;return {ok:true};}
    if(path==='/get')return {value:this.copy.fields[String(p.field)]??null};
    // A step that never answers (a script that does not stop) until the worker dies.
    if(path==='/hang')return new Promise((_,reject)=>this.hanging.push(reject));
    // The Listing state open and status read (#213): analyzed unless a test sets the field `listing`.
    if(path==='/run_ghidra_script'&&String(p.args).startsWith('InsightResearchQueries ')
      &&JSON.parse(Buffer.from(String(p.args).split(' ')[1]!,'base64').toString('utf8')).operation==='/listing_coverage')
      return {success:true,console_output:'INSIGHT_QUERY:'+JSON.stringify({value:{state:this.copy.fields.listing??'analyzed',instructions:3,executable_bytes:4096}})};
    return {path,parameters:p};}
  get running(){return this.alive;}
  async save(){this.check();}
  async stop(){this.alive=false;this.stopped();this.exit();}
}

export const fakeFile=async(dir:string,name:string,content:string)=>{const path=join(dir,name);await mkdir(dir,{recursive:true});await writeFile(path,content);return {path,sha256:sha(content),size:Buffer.byteLength(content)};};
export {copyFile};
