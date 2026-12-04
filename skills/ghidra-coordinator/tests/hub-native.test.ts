// Native hub check against a real Ghidra 12.1.2 runtime (read-only use). Skipped unless INSIGHT_TEST_GHIDRA_HOME and
// INSIGHT_TEST_JAVA point at one. Pins the auto-provisioning wrapper to Ghidra internals (docs/HUB.md, Identity).
import test from 'node:test';
import assert from 'node:assert/strict';
import {execFile,spawn} from 'node:child_process';
import {mkdtemp,mkdir,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {delimiter,dirname,join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {promisify} from 'node:util';
import {createInterface} from 'node:readline';
import {moduleJars,nativeJvmDirectories} from '../src/native-inputs.js';
import {javaClasspathArguments} from '../src/tool-runtime/java-arguments.js';
import {HttpHubClient} from '../src/hub/client.js';

const run=promisify(execFile);
const ghidraHome=process.env.INSIGHT_TEST_GHIDRA_HOME,java=process.env.INSIGHT_TEST_JAVA;
const delay=(ms:number)=>new Promise(r=>setTimeout(r,ms));
const alive=(pid:number)=>{try{process.kill(pid,0);return true;}catch{return false;}};

const probeSource=`import ghidra.GhidraApplicationLayout;import ghidra.framework.*;import ghidra.framework.client.*;
public class InsightHubProbe{public static void main(String[] a)throws Exception{
 Application.initializeApplication(new GhidraApplicationLayout(),new HeadlessGhidraApplicationConfiguration());
 RepositoryServerAdapter s=ClientUtil.getRepositoryServer(a[0],Integer.parseInt(a[1]),true);
 if(!s.isConnected()){System.out.println("RESULT connected=false");System.exit(2);}
 RepositoryAdapter r=s.getRepository(a[2]);r.connect();
 System.out.println("RESULT user="+r.getUser().getName()+" write="+r.getUser().hasWritePermission());
 Thread.sleep(Long.parseLong(a[3]));System.exit(0);}}`;

test('hub runs Ghidra Server without authentication: two client names get write access; a killed hub leaves no JVM',
  {skip:!ghidraHome||!java?'set INSIGHT_TEST_GHIDRA_HOME and INSIGHT_TEST_JAVA':false,timeout:600_000},async()=>{
  const root=await mkdtemp(join(tmpdir(),'insight-hub-native-')),dataRoot=join(root,'hub'),port=23230;
  const fixture=fileURLToPath(new URL('./hub-run-fixture.js',import.meta.url));
  const hub=spawn(process.execPath,[fixture,JSON.stringify({dataRoot,listen:'127.0.0.1',port,runtime:{java,ghidraHome,fingerprint:'native-test'}})],{stdio:['ignore','pipe','pipe'],windowsHide:true});
  let ghidraPid:number|undefined,log='';
  hub.stderr.on('data',d=>log+=d);
  const ready=new Promise<void>((resolve,reject)=>{
    createInterface({input:hub.stdout}).on('line',line=>{if(line==='READY')resolve();const m=/^GHIDRA (\d+)$/.exec(line);if(m)ghidraPid=Number(m[1]);});
    hub.once('exit',code=>reject(new Error('hub exited '+code+': '+log)));
  });
  try{
    await ready;
    const client=new HttpHubClient(`http://127.0.0.1:${port}`);
    const endpoint=await client.ensureGhidra('native-test');
    assert.deepEqual(endpoint,{host:'127.0.0.1',port:port+1,runtimeFingerprint:'native-test'});
    const project=await client.project('native');
    assert.equal((await client.project('native')).id,project.id);

    const classes=join(root,'probe');await mkdir(classes,{recursive:true});
    const source=join(classes,'InsightHubProbe.java');await writeFile(source,probeSource);
    const jars=(await moduleJars(ghidraHome!)).join(delimiter),javac=join(dirname(java!),'javac'+(process.platform==='win32'?'.exe':''));
    await run(javac,await javaClasspathArguments(classes,'ghidra',javac,['-proc:none','-nowarn','-cp',jars,'-d',classes,source]),{timeout:120_000});
    const probe=async(user:string)=>{
      const home=join(root,'home-'+user);await mkdir(home,{recursive:true});
      const args=['-Djava.awt.headless=true','-Dghidra.home='+ghidraHome,'-Duser.name='+user,...nativeJvmDirectories(home),'-cp',classes+delimiter+jars,
        'InsightHubProbe',endpoint.host,String(endpoint.port),project.repository,'6000'];
      const {stdout}=await run(java!,await javaClasspathArguments(home,'ghidra',java!,args),{timeout:180_000,maxBuffer:1<<22});
      return stdout.split(/\r?\n/).filter(l=>l.startsWith('RESULT')).join('\n');
    };
    let clients=0;
    const watch=setInterval(()=>void client.status().then(s=>{clients=Math.max(clients,Number((s.ghidra as {clients?:number}).clients??0));},()=>{}),500);
    const results=await Promise.all([probe('a.HOST1'),probe('b.HOST2')]).finally(()=>clearInterval(watch));
    assert.deepEqual(results,['RESULT user=a.HOST1 write=true','RESULT user=b.HOST2 write=true']);
    assert.ok(clients>=1,'the hub sees connected Ghidra clients');
    assert.equal((await client.status()).ghidra.running,true);

    for(let i=0;i<50&&!ghidraPid;i++)await delay(100);
    assert.ok(ghidraPid&&alive(ghidraPid),'Ghidra Server JVM runs');
    hub.kill('SIGKILL');
    for(let i=0;i<150&&alive(ghidraPid!);i++)await delay(200);
    assert.equal(alive(ghidraPid!),false,'Ghidra Server exits when its hub dies');
  }finally{
    if(hub.exitCode===null&&hub.signalCode===null)hub.kill('SIGKILL');
    if(ghidraPid&&alive(ghidraPid))process.kill(ghidraPid);
    await delay(500);await rm(root,{recursive:true,force:true}).catch(()=>{});
  }
});
