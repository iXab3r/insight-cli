import test from'node:test';import assert from'node:assert/strict';import{HttpBridge,decodeMcp}from'../src/transport.js';
test('MCP success envelope with error, missing or malformed content is rejected',()=>{
 for(const result of [{isError:true,content:[{type:'text',text:'{}'}]},{isError:false,content:[{type:'text',text:'{"error":"synthetic failure"}'}]},{isError:false,content:[]},{isError:false,content:[{type:'text',text:'{"success":false}'}]}])assert.throws(()=>decodeMcp(result));
 assert.deepEqual(decodeMcp({isError:false,content:[{type:'text',text:'{"status":"success"}'}]}),{status:'success'});
 assert.deepEqual(decodeMcp({isError:false,content:[{type:'text',text:'["first","second"]'}]}),['first','second']);
});
test('HTTP queries accept bounded array results and retain useful backend domain failures',async()=>{
 const fetch=async(input:string|URL|Request)=>String(input).endsWith('/mcp/schema')?
   Response.json({tools:[{path:'/list',method:'GET',params:[]},{path:'/inspect',method:'GET',params:[]}]}):
   String(input).endsWith('/list')?Response.json(['first','second']):Response.json({error:'No P-code operations at the selected address'});
 const bridge=new HttpBridge('http://127.0.0.1:19001',fetch as typeof globalThis.fetch);
 assert.deepEqual(await bridge.call('/list'),['first','second']);
 await assert.rejects(bridge.call('/inspect'),/No P-code operations/);
});
test('HTTP status alone is insufficient, schema controls body/query selectors',async()=>{
 const requests:{url:string;init?:RequestInit}[]=[];
 const fetch=async(input:string|URL|Request,init?:RequestInit)=>{const url=String(input);requests.push({url,init});if(url.endsWith('/mcp/schema'))return new Response(JSON.stringify({tools:[{path:'/set_comment',method:'POST',params:[{name:'program',source:'query'},{name:'address',source:'body'},{name:'comment',source:'body'}]}]}));return new Response('{"success":false}');};
 const bridge=new HttpBridge('http://127.0.0.1:19000',fetch as typeof globalThis.fetch);
 await assert.rejects(bridge.call('/set_comment',{program:'/fixture.exe',address:'140001000',comment:'Synthetic'}),/operation failed/);
 assert.ok(requests[1]!.url.includes('program=%2Ffixture.exe'));assert.deepEqual(JSON.parse(String(requests[1]!.init?.body)),{address:'140001000',comment:'Synthetic'});
 await assert.rejects(bridge.call('/set_comment',{unknown:'selector'}),/parameter/);
});
test('worker URLs require an exact loopback port',()=>{for(const endpoint of ['http://example.test:19000','http://127.0.0.1','https://127.0.0.1:19000','http://user:password@127.0.0.1:19000'])assert.throws(()=>new HttpBridge(endpoint));});
test('initial import allows analysis to exceed discovery budget without retrying the operation',async t=>{
 const budgets:number[]=[],paths:string[]=[];
 t.mock.method(AbortSignal,'timeout',(ms:number)=>{budgets.push(ms);return new AbortController().signal;});
 const fetch=async(input:string|URL|Request)=>{const path=new URL(String(input)).pathname;paths.push(path);return Response.json(path==='/mcp/schema'?{tools:[{path:'/import_file',method:'POST',params:[]}]}:{success:true});};
 await new HttpBridge('http://127.0.0.1:19000',fetch as typeof globalThis.fetch).call('/import_file');
 assert.deepEqual(budgets,[30000,600000]);assert.deepEqual(paths,['/mcp/schema','/import_file']);
});
test('timeout and caller cancellation retain useful operation details without exposing credentials',async t=>{
 t.mock.method(AbortSignal,'timeout',()=>AbortSignal.abort(new DOMException('Timed out','TimeoutError')));
 const fetch=async(_input:string|URL|Request,init?:RequestInit)=>{init!.signal!.throwIfAborted();return Response.json({});};
 const timeout=new HttpBridge('http://127.0.0.1:19000',fetch as typeof globalThis.fetch,undefined,'private-test-token');
 await assert.rejects(timeout.instance(),(error:unknown)=>{const e=error as {code:string;message:string;result:unknown};assert.equal(e.code,'coordinator.timeout');assert.match(e.message,/mcp\/instance_info.*30 seconds/);assert.doesNotMatch(e.message,/private-test-token|19000/);return true;});
 const cancelled=new HttpBridge('http://127.0.0.1:19000',fetch as typeof globalThis.fetch,AbortSignal.abort());
 await assert.rejects(cancelled.instance(),(error:unknown)=>(error as {code:string}).code==='coordinator.cancelled');
});
test('response stream failure is a bounded transport error rather than a raw stack',async()=>{
 const fetch=async()=>new Response(new ReadableStream({start(controller){controller.error(new Error('private native error'));}}));
 await assert.rejects(new HttpBridge('http://127.0.0.1:19000',fetch as typeof globalThis.fetch).instance(),/Ghidra request \/mcp\/instance_info did not complete/);
});

test('transport diagnostics distinguish connection and response-stream failures without replay or private text',async()=>{
 for(const phase of ['fetch','body'] as const){
  let calls=0;const secret='SYNTHETIC_PRIVATE_TRANSPORT_TEXT';
  const failure=new TypeError(secret,{cause:Object.assign(new Error(secret),{code:phase==='fetch'?'ECONNREFUSED':'ECONNRESET'})});
  const fetch=async()=>{calls++;if(phase==='fetch')throw failure;return new Response(new ReadableStream({start(controller){controller.error(failure);}}));};
  await assert.rejects(new HttpBridge('http://127.0.0.1:19009',fetch as typeof globalThis.fetch,undefined,secret).call('/set_comment'),(error:unknown)=>{
   const e=error as {code:string;result:any};assert.equal(e.code,'coordinator.transport');assert.equal(e.result.operation,'/mcp/schema');assert.deepEqual(e.result.transport,{phase,method:'GET',port:19009,errorName:'TypeError',causeCodes:[phase==='fetch'?'ECONNREFUSED':'ECONNRESET']});assert.doesNotMatch(JSON.stringify(e.result),new RegExp(secret));return true;
  });assert.equal(calls,1);
 }
});
test('HTTP rejection retains its status without logging response content or credentials',async()=>{
 const fetch=async()=>new Response('SYNTHETIC_PRIVATE_HTTP_BODY',{status:503});
 await assert.rejects(new HttpBridge('http://127.0.0.1:19010',fetch as typeof globalThis.fetch,undefined,'SYNTHETIC_TOKEN').instance(),(error:unknown)=>{
  const e=error as {code:string;result:any};assert.equal(e.code,'coordinator.remote');assert.deepEqual(e.result.transport,{phase:'status',method:'GET',port:19010,causeCodes:[],httpStatus:503});assert.doesNotMatch(JSON.stringify(e),/SYNTHETIC/);return true;
 });
});
test('network cause extraction is bounded and rejects arbitrary codes, getters and spoofed trace fields',async()=>{
 const {transportDiagnostic,diagnosticFailure}=await import('../src/diagnostic-error.js');const {CliError}=await import('@eyeauras/cli-factory');
 const cycle:any={name:'SYNTHETIC_SECRET_NAME',code:'SYNTHETIC_SECRET_CODE'};cycle.cause=cycle;cycle.errors=[{code:'ECONNRESET'},{code:'ECONNREFUSED'},{code:'EPIPE'},{code:'ENOBUFS'},{code:'ETIMEDOUT'}];
 const detail=transportDiagnostic(cycle,'fetch','GET',19000);assert.equal(detail.causeCodes.length,4);assert.doesNotMatch(JSON.stringify(detail),/SYNTHETIC/);
 const hostile=Object.defineProperties({},{name:{get(){throw Error('SYNTHETIC');}},code:{get(){throw Error('SYNTHETIC');}},cause:{get(){throw Error('SYNTHETIC');}}});assert.deepEqual(transportDiagnostic(hostile,'fetch','GET',19000).causeCodes,[]);
 const raw={phase:{toString:()=> 'fetch',secret:'SYNTHETIC'},method:'GET',port:19000,causeCodes:['ECONNRESET']};assert.deepEqual(diagnosticFailure(new CliError('SYNTHETIC',{code:'coordinator.transport',result:{transport:raw}})),{code:'coordinator.transport'});
});

test('a real loopback socket reset is identified and does not dispatch a mutation',async t=>{
 const {createServer}=await import('node:http');let schemaRequests=0,mutations=0;
 const server=createServer((request,response)=>{if(request.url==='/mcp/schema'){schemaRequests++;request.socket.destroy();}else{mutations++;response.end('{}');}});
 await new Promise<void>(resolve=>server.listen(0,'127.0.0.1',resolve));t.after(()=>new Promise<void>(resolve=>{server.closeAllConnections();server.close(()=>resolve());}));
 const port=(server.address() as {port:number}).port;
 await assert.rejects(new HttpBridge('http://127.0.0.1:'+port).call('/set_comment'),(error:unknown)=>{
  const e=error as any;assert.equal(e.code,'coordinator.transport');assert.equal(e.result.transport.phase,'fetch');assert.equal(e.result.transport.port,port);assert.ok(e.result.transport.causeCodes.some((code:string)=>['UND_ERR_SOCKET','ECONNRESET'].includes(code)));return true;
 });assert.equal(schemaRequests,1);assert.equal(mutations,0);
});
test('an owned helper script runs in a leased worker and falls back to the inline provider only before it ran',async()=>{
 const requests:{url:URL;init?:RequestInit}[]=[];let owned:()=>Response|Promise<Response>=()=>Response.json({success:true,console_output:'INSIGHT_NATIVE:{}'});
 const fetch=async(input:string|URL|Request,init?:RequestInit)=>{
  const url=new URL(String(input));requests.push({url,init});
  if(url.pathname==='/mcp/schema')return Response.json({tools:[{path:'/run_script_inline',method:'POST',params:[{name:'program',source:'body'},{name:'code',source:'body'},{name:'args',source:'body'}]}]});
  if(url.pathname==='/insight/script')return owned();
  return Response.json({success:true,console_output:'inline'});
 };
 const bridge=new HttpBridge('http://127.0.0.1:19000',fetch as typeof globalThis.fetch,undefined,'private-test-token');
 const inline=()=>requests.filter(request=>request.url.pathname==='/run_script_inline');
 // Without an owned listener (GUI or unleased worker) the inline provider compiles the renamed source.
 assert.deepEqual(await bridge.script('/fixture.exe','InsightResearchQueries','YXJn'),{success:true,console_output:'inline'});
 const compiled=JSON.parse(String(inline()[0]!.init?.body));
 assert.match(compiled.code,/public class InsightResearchQueries_[a-f0-9]{32} extends GhidraScript/);assert.equal(compiled.args,'YXJn');assert.equal(compiled.program,'/fixture.exe');
 // A leased worker runs its precompiled class: one authenticated request to its own listener, no compilation.
 bridge.owned={port:19001,helpers:'a'.repeat(64)};requests.length=0;
 assert.deepEqual(await bridge.script('/fixture.exe','InsightResearchQueries','YXJn'),{success:true,console_output:'INSIGHT_NATIVE:{}'});
 assert.equal(requests.length,1);assert.equal(requests[0]!.url.href,'http://127.0.0.1:19001/insight/script');
 assert.deepEqual(JSON.parse(String(requests[0]!.init?.body)),{helpers:'a'.repeat(64),script:'InsightResearchQueries',program:'/fixture.exe',args:'YXJn'});
 assert.equal((requests[0]!.init?.headers as Record<string,string>).Authorization,'Bearer private-test-token');
 // A worker that cannot serve the script (409 with such a reason, or 404 without the listener) ran nothing: the inline provider is used.
 for(const [status,reason] of [[409,'helpers'],[409,'script'],[409,'provider'],[409,'program'],[409,'unavailable'],[404,'']] as const){
  requests.length=0;owned=()=>Response.json({state:'not_executed',reason},{status});
  assert.deepEqual(await bridge.script('/fixture.exe','InsightResearchQueries'),{success:true,console_output:'inline'});assert.equal(inline().length,1);
  assert.equal(Object.hasOwn(JSON.parse(String(inline()[0]!.init?.body)),'args'),false);
 }
 // A retiring or saturated worker (or an unexplained refusal) receives nothing by the other listener either.
 requests.length=0;
 for(const reason of ['retiring','busy','other',undefined]){
  owned=()=>Response.json({state:'not_executed',...(reason?{reason}:{})},{status:409});
  await assert.rejects(bridge.script('/fixture.exe','InsightResearchQueries'),(error:unknown)=>(error as {code:string}).code==='coordinator.busy');
 }
 owned=()=>new Response('not json',{status:409});await assert.rejects(bridge.script('/fixture.exe','InsightResearchQueries'),(error:unknown)=>(error as {code:string}).code==='coordinator.busy');
 assert.equal(requests.every(request=>request.url.pathname==='/insight/script'),true);
 // A script that ran and failed, another status or a lost reply is never run a second time.
 requests.length=0;owned=()=>Response.json({success:false,error:'IllegalStateException: Saved native view changed',console_output:''});
 await assert.rejects(bridge.script('/fixture.exe','InsightResearchQueries'),(error:unknown)=>(error as {code:string;message:string}).code==='coordinator.remote'&&/Saved native view changed/.test((error as Error).message));
 owned=()=>new Response('{}',{status:500});await assert.rejects(bridge.script('/fixture.exe','InsightResearchQueries'),(error:unknown)=>(error as {code:string}).code==='coordinator.remote');
 owned=()=>{throw new TypeError('fetch failed');};await assert.rejects(bridge.script('/fixture.exe','InsightResearchQueries'),(error:unknown)=>(error as {code:string}).code==='coordinator.transport');
 assert.equal(inline().length,0);
 await assert.rejects(bridge.script('/fixture.exe','../Other'),(error:unknown)=>(error as {code:string}).code==='coordinator.invalid');
});
