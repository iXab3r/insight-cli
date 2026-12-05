import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,readFile,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {defaultHubSettings,hubSettingsPath} from '../src/core/layout.js';
import {hubUrl,localHubUrl,readHubSettings,remoteAddress,validateHubSettings,writeHubSettings} from '../src/hub/settings.js';
import {hubAddresses} from '../src/hub/server.js';
import {LaunchdAutostart,SystemdAutostart,WindowsAutostart,launchdPlist,systemdUnit,windowsTaskXml,type Exec} from '../src/hub/autostart.js';
import {hubRunArguments} from '../src/hub/client.js';

const code=(fn:()=>unknown)=>{try{fn();}catch(error){return (error as {code?:string}).code;}return 'ok';};

test('hub settings: defaults when absent, validated round trip, URLs per mode',async()=>{
  const roaming=await mkdtemp(join(tmpdir(),'insight-hub-settings-'));
  try{
    assert.deepEqual(await readHubSettings(roaming),defaultHubSettings());
    const shared={schema:1 as const,hub:'local' as const,listen:'100.64.1.2',port:23250,dataRoot:join(roaming,'hub-data')};
    await writeHubSettings(roaming,shared);
    assert.deepEqual(await readHubSettings(roaming),shared);
    assert.deepEqual(JSON.parse(await readFile(hubSettingsPath(roaming),'utf8')),shared);
    assert.equal(hubUrl(shared),'http://127.0.0.1:23250','a local client reaches its own shared hub over loopback');
    assert.equal(hubUrl({...shared,hub:'remote',remote:'hub.example:13100'}),'http://hub.example:13100');
    assert.equal(code(()=>validateHubSettings({...shared,port:65534})),'hub.invalid');
    assert.equal(code(()=>validateHubSettings({...shared,hub:'remote'})),'hub.invalid');
    assert.equal(code(()=>validateHubSettings({...shared,dataRoot:'relative'})),'hub.invalid');
    assert.equal(code(()=>validateHubSettings({...shared,listen:'bad host!'})),'hub.invalid');
    assert.equal(code(()=>validateHubSettings({...shared,schema:2})),'hub.invalid');
    await writeFile(hubSettingsPath(roaming),'{broken');
    await assert.rejects(readHubSettings(roaming),(e:{code?:string})=>e.code==='hub.invalid');
    assert.deepEqual(hubRunArguments(shared,'/root'),['--data-root','/root','--listen','100.64.1.2','--port','23250']);
  }finally{await rm(roaming,{recursive:true,force:true});}
});

test('hub listen addresses: wildcards are refused, IPv6 is dialled and bound on its own loopback, remote IPv6 is bracketed',()=>{
  const base=defaultHubSettings();
  for(const listen of ['0.0.0.0','::','[::]','::0'])assert.equal(code(()=>validateHubSettings({...base,listen})),'hub.invalid',listen);
  assert.throws(()=>validateHubSettings({...base,listen:'0.0.0.0'}),/wildcard/);
  assert.equal(validateHubSettings({...base,listen:'[fd7a:115c::5]'}).listen,'fd7a:115c::5','brackets are dropped from a listen address');
  assert.equal(localHubUrl({listen:'fd7a:115c::5',port:23250}),'http://[::1]:23250');
  assert.equal(localHubUrl({listen:'::1',port:23250}),'http://[::1]:23250');
  assert.equal(localHubUrl({listen:'100.64.1.2',port:23250}),'http://127.0.0.1:23250');
  assert.equal(localHubUrl({listen:'localhost',port:23250}),'http://127.0.0.1:23250');
  assert.deepEqual(hubAddresses('fd7a:115c::5'),['fd7a:115c::5','::1']);
  assert.deepEqual(hubAddresses('::1'),['::1']);
  assert.deepEqual(hubAddresses('localhost'),['127.0.0.1']);
  assert.deepEqual(hubAddresses('100.64.1.2'),['100.64.1.2','127.0.0.1']);
  assert.equal(remoteAddress('[fd7a:115c::5]:13100'),'[fd7a:115c::5]:13100');
  assert.equal(hubUrl({...base,hub:'remote',remote:'[fd7a:115c::5]:13100'}),'http://[fd7a:115c::5]:13100');
  for(const bad of ['fd7a:115c::5:13100','[fd7a::5:13100','[not-ip]:13100','host:99999'])assert.equal(code(()=>remoteAddress(bad)),'hub.invalid',bad);
});

const command={executable:'C:\\Program Files\\nodejs\\node.exe',arguments:['C:\\pkg dir\\dist\\src\\bin.js','hub','run']};

test('Windows Task Scheduler definition: logon without admin, boot with S4U, no time limit, hidden console',()=>{
  const logon=windowsTaskXml({at:'logon',user:'HOST\\alice',...command});
  assert.match(logon,/<LogonTrigger><Enabled>true<\/Enabled><UserId>HOST\\alice<\/UserId><\/LogonTrigger>/);
  assert.match(logon,/<LogonType>InteractiveToken<\/LogonType>/);
  assert.match(logon,/<ExecutionTimeLimit>PT0S<\/ExecutionTimeLimit>/);
  assert.match(logon,/<MultipleInstancesPolicy>IgnoreNew<\/MultipleInstancesPolicy>/);
  assert.match(logon,/<Command>conhost.exe<\/Command><Arguments>--headless &quot;C:\\Program Files\\nodejs\\node.exe&quot; &quot;C:\\pkg dir\\dist\\src\\bin.js&quot; hub run<\/Arguments>/);
  const boot=windowsTaskXml({at:'boot',user:'HOST\\alice',...command});
  assert.match(boot,/<BootTrigger>/);assert.match(boot,/<LogonType>S4U<\/LogonType>/);assert.doesNotMatch(boot,/LogonTrigger/);
});

test('systemd user unit and launchd agent run the installed CLI entry point',()=>{
  const unit=systemdUnit({executable:'/usr/bin/node',arguments:['/opt/my cli/bin.js','hub','run']});
  assert.match(unit,/^ExecStart=\/usr\/bin\/node "\/opt\/my cli\/bin.js" hub run$/m);
  assert.match(unit,/^WantedBy=default.target$/m);assert.match(unit,/^Restart=on-failure$/m);
  const plist=launchdPlist({label:'com.insight-cli.insight-cli-hub',executable:'/usr/local/bin/node',arguments:['/opt/a&b/bin.js','hub','run']});
  assert.match(plist,/<key>Label<\/key><string>com.insight-cli.insight-cli-hub<\/string>/);
  assert.match(plist,/<string>\/opt\/a&amp;b\/bin.js<\/string>\n {4}<string>hub<\/string>\n {4}<string>run<\/string>/);
  assert.match(plist,/<key>RunAtLoad<\/key><true\/>/);
});

const recorder=(answers:Record<string,{code:number;stdout?:string}>)=>{
  const calls:string[]=[];
  const exec:Exec=async(file,args)=>{const line=[file,...args].join(' ');calls.push(line);
    const hit=Object.entries(answers).find(([prefix])=>line.startsWith(prefix))?.[1]??{code:0};return {code:hit.code,stdout:hit.stdout??'',stderr:hit.code?'denied':''};};
  return {calls,exec};
};

test('Windows registration is read from, written to and removed from Task Scheduler only',async()=>{
  const absent=recorder({'schtasks.exe /Query':{code:1},'schtasks.exe /Delete':{code:1}});
  const w=new WindowsAutostart('insight-cli-hub-test',absent.exec,()=>command);
  assert.deepEqual(await w.probe(),{installed:false,name:'insight-cli-hub-test',mechanism:'Task Scheduler'});
  assert.deepEqual(await w.uninstall(),{installed:false,name:'insight-cli-hub-test',mechanism:'Task Scheduler'},'removing an absent task is no failure');
  const stuck=recorder({'schtasks.exe /Delete':{code:1}});
  await assert.rejects(new WindowsAutostart('t',stuck.exec,()=>command).uninstall(),/Removing the task/);
  const present=recorder({'schtasks.exe /Query':{code:0,stdout:'<Task><Triggers><BootTrigger/></Triggers></Task>'}});
  const p=new WindowsAutostart('insight-cli-hub-test',present.exec,()=>command);
  assert.equal((await p.install('boot',['--java','/j'])).at,'boot');
  assert.match(present.calls.find(c=>c.includes('/Create'))!,/^schtasks.exe \/Create \/TN insight-cli-hub-test \/XML \S+\.xml \/F$/);
  await p.start();assert.ok(present.calls.includes('schtasks.exe /Run /TN insight-cli-hub-test'));
  const denied=recorder({'schtasks.exe /Create':{code:1}});
  await assert.rejects(new WindowsAutostart('t',denied.exec,()=>command).install('boot'),/elevated shell/);
});

test('systemd and launchd registrations write the definition and call the system tool',async()=>{
  const home=await mkdtemp(join(tmpdir(),'insight-hub-home-'));const xdg=process.env.XDG_CONFIG_HOME;delete process.env.XDG_CONFIG_HOME;
  try{
    const s=recorder({'systemctl --user is-enabled':{code:0,stdout:'enabled\n'},'loginctl show-user':{code:0,stdout:'yes\n'}});
    const unit=new SystemdAutostart('insight-cli-hub-test',s.exec,()=>command,home);
    assert.equal((await unit.install('boot')).at,'boot');
    assert.match(await readFile(join(home,'.config','systemd','user','insight-cli-hub-test.service'),'utf8'),/^ExecStart=/m);
    assert.ok(s.calls.includes('systemctl --user enable insight-cli-hub-test.service'));
    assert.ok(s.calls.some(c=>c.startsWith('loginctl enable-linger ')));
    await unit.uninstall();
    await assert.rejects(readFile(unit.file));
    assert.ok(s.calls.includes('systemctl --user disable insight-cli-hub-test.service'));

    const l=recorder({});
    const agent=new LaunchdAutostart('insight-cli-hub-test',l.exec,()=>command,home,501);
    await assert.rejects(agent.install('boot'),(e:{code?:string})=>e.code==='hub.invalid');
    assert.deepEqual(await agent.install('logon'),{installed:true,at:'logon',name:'insight-cli-hub-test',mechanism:'launchd LaunchAgent'});
    assert.ok(l.calls.includes(`launchctl bootstrap gui/501 ${agent.file}`));
    assert.equal((await agent.uninstall()).installed,false);
  }finally{if(xdg!==undefined)process.env.XDG_CONFIG_HOME=xdg;await rm(home,{recursive:true,force:true});}
});
