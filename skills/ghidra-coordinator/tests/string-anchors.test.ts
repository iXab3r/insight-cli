import test from 'node:test';
import assert from 'node:assert/strict';
import {writeFile} from 'node:fs/promises';
import {join} from 'node:path';
import {createCliFixture} from '@eyeauras/cli-factory/testing';
import {createInsightCli} from '../src/cli.js';
import {anchorAlgorithm,anchorRequest,inspectAnchors} from '../src/string-anchors.js';
import type {Scope} from '../src/workspace.js';
import type {ResearchBackend} from '../src/research.js';
const who:Scope={session:'s_owned',target:'t_owned'};
const options={text:'Widget',encodings:'ascii',scanFrom:'1000',scanThrough:'1fff'};
const request=()=>anchorRequest(options,who);
function result(complete=false){return {algorithm:anchorAlgorithm,encodings:['ascii'],modification:'1',matches:[{encoding:'ascii',matchAddress:'1012',matchByteLength:6,matchOffsetBytes:2,literalCandidate:{start:'1010',terminatorAddress:'101a',byteLength:10,textFrom:'1010',text:'a/Widget.x',textBytes:Buffer.from('a/Widget.x').toString('hex'),textByteLength:10,leftBoundary:'nul',rightBoundary:'nul',boundariesComplete:true,decoding:'valid',complete:true,reason:'complete'}}],scan:{from:{address:'1000',encoding:'ascii'},through:'1fff',next:complete?null:{address:'1013',encoding:'ascii'},complete,reason:complete?'exhausted':'result_limit',bytesRead:4096,testedPairs:19,candidates:1,elapsedMs:.1}};}
test('literal validation, explicit encodings, numeric range/cap and bounded page controls',()=>{
 const normalized=anchorRequest({...options,encodings:'utf16le, ascii',scanFrom:'0x001000'},who);
 assert.deepEqual(normalized.query.encodings,['ascii','utf16le']);assert.equal(normalized.query.start,'1000');
 for(const change of [{text:''},{text:'\0'},{text:'x'.repeat(257)},{text:'\ud800'},{text:'\udc00'},{text:'Ω'},{encodings:'utf8'},{encodings:'ascii,ascii'},{encodings:''},{scanThrough:'fff'},{scanFrom:'ram:1000'},{maxStringBytes:17},{maxStringBytes:14},{maxBytes:32767},{maxCandidates:0},{timeoutSeconds:31},{limit:1001}])assert.throws(()=>anchorRequest({...options,...change},who));
 assert.equal(anchorRequest({...options,text:'😀',encodings:'utf16le'},who).query.text,'😀');
});
test('stateless cursor binds scope/view/query, retains budgets, permits only page-control overrides',async()=>{
 const view='a'.repeat(64);let calls=0;
 const backend={call:async()=>{calls++;return result();}} as unknown as ResearchBackend;
 const first=await inspectAnchors(backend,who,request(),view),cursor=first.value.cursor!;
 const next=anchorRequest({cursor,limit:'17'},who);assert.equal(next.from.address,'1013');assert.equal(next.budgets.limit,17);assert.equal(next.budgets.max_bytes,4194304);assert.deepEqual(next.query,request().query);
 for(const key of ['text','encodings','scanFrom','scanThrough','maxStringBytes'])assert.throws(()=>anchorRequest({cursor,[key]:'x'},who));
 for(const value of ['x','sa1.e30','sa1.__8'])assert.throws(()=>anchorRequest({cursor:value},who));
 await assert.rejects(inspectAnchors(backend,who,next,'b'.repeat(64)),/view changed/);assert.equal(calls,1);
 backend.call=async()=>{throw Error('Native refused the scan');};
 await assert.rejects(inspectAnchors(backend,who,request(),view),/Native refused/);
 const token=JSON.parse(Buffer.from(cursor.slice(4),'base64url').toString());token.budgets={};assert.throws(()=>anchorRequest({cursor:'sa1.'+Buffer.from(JSON.stringify(token)).toString('base64url')},who));
});
test('the facade returns the native anchor result whole, with no size limit',async()=>{
 const big=result();(big as any).matches=Array(4000).fill({text:'x'.repeat(300)});
 const backend={call:async()=>big} as unknown as ResearchBackend;
 assert.equal(((await inspectAnchors({call:async()=>result()} as unknown as ResearchBackend,who,request(),'a'.repeat(64))).value as Record<string,unknown>).algorithm,anchorAlgorithm);
 assert.equal(((await inspectAnchors(backend,who,request(),'a'.repeat(64))).value as any).matches.length,4000);
});
