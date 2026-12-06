import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm,stat} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {inspectFunctions} from '../src/function-inspection.js';
import type {ResearchBackend} from '../src/research.js';
test('large bulk results and saved sources are returned whole; more than 20 selectors are refused before a call',async t=>{
 const root=await mkdtemp(join(tmpdir(),'bounded-functions-'));t.after(()=>rm(root,{recursive:true,force:true}));let code='return;',comments='x'.repeat(1048576),calls=0;
 const backend={call:async()=>{calls++;return {functions:{one:{name:'one',entry_point:'1000',decompiled_code:code,comments}}};}} as unknown as ResearchBackend;
 const selected={session:'s_fixture',target:'t_fixture'},parameters={functions:'one',fields:'entry_point,decompiled_code,comments'},options={limit:4,offset:0,total:4,saveDirectory:join(root,'saved')},view={identity:'owned'};
 await inspectFunctions(backend,selected,parameters,{...options,saveDirectory:undefined},view);
 comments='';code='x'.repeat(4*1024**2+1);await inspectFunctions(backend,selected,parameters,options,view);assert.equal((await stat(options.saveDirectory)).isDirectory(),true);
 await assert.rejects(inspectFunctions(backend,selected,{functions:Array.from({length:21},(_,i)=>'f'+i).join(',')},options,view),{code:'coordinator.invalid'});assert.equal(calls,2);
});
