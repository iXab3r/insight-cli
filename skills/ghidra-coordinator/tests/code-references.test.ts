import test from 'node:test';
import assert from 'node:assert/strict';
import {writeFile} from 'node:fs/promises';
import {join} from 'node:path';
import {createCliFixture} from '@eyeauras/cli-factory/testing';
import {createInsightCli} from '../src/cli.js';
import {referenceAlgorithm,referenceForms,referenceRequest,inspectCodeReferences} from '../src/code-references.js';
import type {Scope} from '../src/workspace.js';
import type {ResearchBackend} from '../src/research.js';
const who:Scope={session:'s_owned',target:'t_owned'};
const request=()=>referenceRequest({to:'2000',forms:'call-rel32',scanFrom:'1000',scanThrough:'1fff'},who);
function result(complete=false){return {algorithm:referenceAlgorithm,language:'x86:LE:64:default',forms:['call-rel32'],matches:[{from:'1000',to:'2000',form:'call-rel32',bytes:'e8fb0f0000',length:5,operand_index:0,operand_bits:64,target_role:'direct-call-target',validation:'decoded',boundary:'unconfirmed',instruction:'CALL 0x2000'}],scan:{from:'1000',through:'1fff',next_start:complete?null:'1001',complete,reason:complete?'exhausted':'result_limit',bytes_read:15,tested_starts:1,visited_candidates:1,elapsed_ms:0.1},read_only:{modification_unchanged:true}};}
test('stateless continuation normalizes query, inherits controls, rejects selectors/malformed/scope and changed views',async()=>{
 const r=request(),observation={modification:'1',incarnation:'owned-process'};let calls=0;
 const backend={call:async()=>{calls++;return result();},observation:async()=>observation} as unknown as ResearchBackend;
 const first=await inspectCodeReferences(backend,who,r,'a'.repeat(64)),cursor=first.value.cursor!;
 const page=referenceRequest({cursor,limit:'17'},who);assert.equal(page.from,'1001');assert.equal(page.budgets.limit,17);assert.equal(page.budgets.max_bytes,r.budgets.max_bytes);assert.deepEqual(page.query,r.query);
 for(const key of ['to','forms','scanFrom','scanThrough'])assert.throws(()=>referenceRequest({cursor,[key]:'1000'},who));
 for(const token of ['x','cr1.e30','cr1.__8'])assert.throws(()=>referenceRequest({cursor:token},who));
 await assert.rejects(inspectCodeReferences(backend,who,page,'b'.repeat(64)),/view changed/);assert.equal(calls,1);
 const decoded=JSON.parse(Buffer.from(cursor.slice(4),'base64url').toString());decoded.budgets={};assert.throws(()=>referenceRequest({cursor:'cr1.'+Buffer.from(JSON.stringify(decoded)).toString('base64url')},who));
 const all=referenceRequest({to:'0x002000,1000',scanFrom:'0',scanThrough:'ffffffffffffffff'},who);assert.deepEqual(all.query.targets,['1000','2000']);assert.deepEqual(all.query.forms,referenceForms);
 for(const options of [{to:'1,01'},{forms:'mov-rip,mov-rip'},{forms:'jmp-rel32'},{maxBytes:'14'},{maxCandidates:'1000001'},{scanThrough:'fff'},{to:'ram:2000'},{to:Array(65).fill('1').join(',')}])assert.throws(()=>referenceRequest({to:'2000',scanFrom:'1000',scanThrough:'1fff',...options},who));
});
test('the facade returns Ghidra\'s scan result whole, with no size limit',async()=>{
 const big=result();(big as any).matches=Array(4000).fill({instruction:'x'.repeat(300)});
 assert.equal(((await inspectCodeReferences({call:async()=>result()} as unknown as ResearchBackend,who,request(),'a'.repeat(64))).value as Record<string,unknown>).algorithm,referenceAlgorithm);
 assert.equal((((await inspectCodeReferences({call:async()=>big} as unknown as ResearchBackend,who,request(),'a'.repeat(64))).value as any).matches).length,4000);
});
