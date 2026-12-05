import test from 'node:test';import assert from 'node:assert/strict';import {compareHttp,harObservations,mitmdumpArguments,mitmdumpLog,type HttpObservation} from '../src/mitmproxy.js';import {createHash} from 'node:crypto';
const row=(id:string,body='body',status=200):HttpObservation=>({kind:'http',id,request:{method:'GET',url:'http://owned.invalid/config',host:'owned.invalid',path:'/config',bodyAvailable:true,bodySha256:'empty',bodyBase64:'',bodyBytes:0,bodyTruncated:false,headers:[],headersTruncated:false},response:{statusCode:status,bodyAvailable:true,bodySha256:body,bodyBase64:'',bodyBytes:4,bodyTruncated:false,headers:[],headersTruncated:false},error:null,pending:false});
test('HTTP comparison ignores unrelated flow identities while preserving actual status and body changes',()=>{const same=compareHttp([row('left')],[row('right')]);assert.equal(same.unchanged,1);assert.equal(same.items.length,0);const changed=compareHttp([row('left')],[row('right','new',201)]);assert.deepEqual(changed.items[0]!.changed,['response.statusCode','response.bodySha256']);assert.equal(changed.items[0]!.left,'left');assert.equal(changed.items[0]!.right,'right');});
test('unavailable bodies and unfinished requests remain unknown, never unchanged',()=>{const a=row('a'),b=row('b');a.response!.bodyAvailable=b.response!.bodyAvailable=false;a.response!.bodySha256=b.response!.bodySha256=null;const result=compareHttp([a],[b]);assert.equal(result.unchanged,0);assert.equal(result.items[0]!.state,'unknown');assert.deepEqual(result.items[0]!.unknown,['response.body']);b.pending=true;assert.ok((compareHttp([a],[b]).items[0]!.unknown as string[]).includes('pending'));});
test('repeated URLs preserve occurrence order and explicit unpaired evidence',()=>{const result=compareHttp([row('first','one'),row('second','two')],[row('third','one')]);assert.equal(result.unchanged,1);assert.equal(result.items.length,1);assert.equal(result.items[0]!.state,'left_only');assert.equal(result.items[0]!.left,'second');assert.match(result.scope,/not proof of causal/);});
// Shaped like mitmproxy 12.2.3 savehar.flow_entry output: a POST with a text body and binary response, an errored flow, and a GET.
const har={log:{version:'1.2',creator:{name:'mitmproxy',version:'12.2.3',comment:''},pages:[],entries:[
 {startedDateTime:'2026-12-05T10:00:00+00:00',time:250,request:{method:'POST',url:'https://owned.invalid:8443/api?x=1',httpVersion:'HTTP/1.1',cookies:[],headers:[{name:'Content-Type',value:'text/plain'},{name:'X-Long',value:'v'.repeat(5000)}],queryString:[{name:'x',value:'1'}],headersSize:40,bodySize:5,postData:{mimeType:'text/plain',text:'hello',params:[]}},
  response:{status:200,statusText:'OK',httpVersion:'HTTP/1.1',cookies:[],headers:[{name:'Content-Type',value:'application/octet-stream'}],content:{size:4,compression:0,mimeType:'application/octet-stream',text:Buffer.from([0,1,2,3]).toString('base64'),encoding:'base64'},redirectURL:'',headersSize:30,bodySize:4},cache:{},timings:{connect:-1,ssl:-1,send:0,receive:0,wait:250}},
 {startedDateTime:'2026-12-05T10:00:01+00:00',time:0,request:{method:'GET',url:'http://owned.invalid/missing',httpVersion:'HTTP/1.1',cookies:[],headers:[],queryString:[],headersSize:0,bodySize:0},
  response:{status:0,statusText:'',httpVersion:'',headers:[],cookies:[],content:{},redirectURL:'',headersSize:-1,bodySize:-1,_transferSize:0,_error:'Connection refused'},cache:{},timings:{connect:-1,ssl:-1,send:0,receive:0,wait:0}},
 {startedDateTime:'2026-12-05T10:00:02+00:00',time:1,request:{method:'GET',url:'http://owned.invalid/third',httpVersion:'HTTP/1.1',cookies:[],headers:[],queryString:[],headersSize:0,bodySize:3},
  response:{status:204,statusText:'No Content',httpVersion:'HTTP/1.1',cookies:[],headers:[],content:{size:0,compression:0,mimeType:'',text:''},redirectURL:'',headersSize:0,bodySize:0},cache:{},timings:{connect:-1,ssl:-1,send:0,receive:0,wait:1}}]}};
test('savehar entries become bounded HTTP observations with entry-ordinal ids',()=>{
 const {items,flowLimited}=harObservations(har,2,1000),[post,failed,third]=items;assert.equal(flowLimited,false);assert.equal(items.length,3);
 assert.equal(post!.id,'flow-1');assert.equal(post!.request.host,'owned.invalid');assert.equal(post!.request.port,8443);assert.equal(post!.request.path,'/api?x=1');assert.equal(post!.request.scheme,'https');
 assert.equal(post!.request.bodySha256,createHash('sha256').update('hello').digest('hex'));assert.equal(post!.request.bodyBase64,Buffer.from('he').toString('base64'));assert.equal(post!.request.bodyTruncated,true);assert.equal(post!.request.bodyBytes,5);
 assert.equal(post!.request.headersTruncated,true);assert.equal(post!.request.headers[1]![1].length,4096);
 assert.equal(post!.response!.statusCode,200);assert.equal(post!.response!.bodyBytes,4);assert.equal(post!.response!.bodyBase64,Buffer.from([0,1]).toString('base64'));assert.equal(post!.timestampEnd!-post!.timestampStart!,0.25);
 assert.equal(failed!.response,null);assert.equal(failed!.error,'Connection refused');assert.equal(failed!.request.bodyAvailable,true);assert.equal(failed!.request.bodyBytes,0);
 // savehar keeps request bodies only for POST/PUT/PATCH: a non-empty GET body is unknown, not empty.
 assert.equal(third!.request.bodyAvailable,false);assert.equal(third!.response!.bodyAvailable,true);assert.equal(third!.response!.bodyBytes,0);
 const limited=harObservations(har,0,2);assert.equal(limited.flowLimited,true);assert.deepEqual(limited.items.map(i=>i.id),['flow-1','flow-2']);
 assert.throws(()=>harObservations({},0,1),/no entries/);
});
test('mitmdump log lines report TLS failures, skipped non-HTTP flows and read errors',()=>{
 const log=mitmdumpLog('[10:00:00.000][127.0.0.1:5000] Client TLS handshake failed. The client does not trust the proxy\'s certificate for owned.invalid (OpenSSL Error)\n[10:00:01.000] Server TLS handshake failed. certificate verify failed\nSkipped 2 flows that weren\'t HTTP flows.\n');
 assert.deepEqual(log.tlsFailures.map(f=>f.side),['client','server']);assert.match(log.tlsFailures[1]!.error,/certificate verify failed/);assert.equal(log.skippedFlows,2);assert.equal(log.readError,null);
 assert.match(mitmdumpLog('Failed to read /x/input.mitm: Invalid data format.').readError!,/^Failed to read/);assert.deepEqual(mitmdumpLog(''),{tlsFailures:[],skippedFlows:0,readError:null});
});
test('mitmdump runs with built-in savehar, save and readfile options and no addon script',()=>{
 const record=mitmdumpArguments('record',{conf:'/q/conf',har:'/q/flows.har',capture:'/q/capture.mitm'},8080),inspect=mitmdumpArguments('inspect',{conf:'/q/conf',har:'/q/flows.har',input:'/q/in.mitm'});
 for(const args of [record,inspect]){assert.ok(!args.includes('-s'));assert.ok(args.includes('hardump=/q/flows.har'));assert.ok(args.includes('confdir=/q/conf'));assert.ok(!args.some(a=>/\.py$/.test(a)));}
 assert.deepEqual(record.slice(record.indexOf('--mode')),['--mode','regular','--listen-host','127.0.0.1','--listen-port','8080','--set','save_stream_file=/q/capture.mitm']);
 assert.deepEqual(inspect.slice(-4),['--set','server=false','--set','rfile=/q/in.mitm']);
});
