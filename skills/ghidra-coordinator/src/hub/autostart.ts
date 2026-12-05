// OS autostart registration of `hub run` (docs/HUB.md, Autostart). The OS registration is the only record:
// nothing here stores an "installed" flag, and a removed registration is never re-created implicitly.
import {execFile} from 'node:child_process';
import {mkdir,rm,stat,writeFile} from 'node:fs/promises';
import {homedir,tmpdir,userInfo} from 'node:os';
import {dirname,join} from 'node:path';
import {randomUUID} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import {hubError} from './settings.js';

export type AutostartAt='logon'|'boot';
export interface AutostartState {installed:boolean;at?:AutostartAt;name:string;mechanism:string}
export interface Autostart {
  readonly name:string;
  probe():Promise<AutostartState>;
  /** `args` are appended to `hub run` (e.g. the initial runtime). */
  install(at:AutostartAt,args?:string[]):Promise<AutostartState>;
  uninstall():Promise<AutostartState>;
  /** Asks the OS to start the registered hub now. */
  start():Promise<void>;
}
export interface Exec {(file:string,args:string[]):Promise<{code:number;stdout:string;stderr:string}>}
export const exec:Exec=(file,args)=>new Promise(resolve=>execFile(file,args,{windowsHide:true,timeout:60000,maxBuffer:1<<22},(error,stdout,stderr)=>
  resolve({code:error?(typeof (error as {code?:unknown}).code==='number'?(error as {code:number}).code:1):0,stdout:String(stdout),stderr:String(stderr||(error&&!stdout?error.message:''))})));

/** Command line the registration runs: the installed CLI entry point, so an upgrade applies on the next start. */
export const hubCommandLine=()=>({executable:process.execPath,arguments:[fileURLToPath(new URL('../bin.js',import.meta.url)),'hub','run']});
export const autostartName=(appName='insight-cli')=>appName+'-hub';

const xml=(value:string)=>value.replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&apos;'}[c]!));
const windowsQuote=(value:string)=>/[\s"]/.test(value)?'"'+value.replace(/(\\*)"/g,'$1$1\\"').replace(/(\\+)$/,'$1$1')+'"':value;

/** Task Scheduler definition. `logon` runs as the interactive user without admin; `boot` uses S4U and needs admin. */
export function windowsTaskXml(input:{at:AutostartAt;user:string;executable:string;arguments:string[]}):string{
  const trigger=input.at==='boot'?'<BootTrigger><Enabled>true</Enabled></BootTrigger>':`<LogonTrigger><Enabled>true</Enabled><UserId>${xml(input.user)}</UserId></LogonTrigger>`;
  // conhost --headless keeps the console hub without a visible window.
  const args=['--headless',input.executable,...input.arguments].map(windowsQuote).join(' ');
  return `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>insight-cli hub</Description></RegistrationInfo>
  <Triggers>${trigger}</Triggers>
  <Principals><Principal id="Author"><UserId>${xml(input.user)}</UserId><LogonType>${input.at==='boot'?'S4U':'InteractiveToken'}</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author"><Exec><Command>conhost.exe</Command><Arguments>${xml(args)}</Arguments></Exec></Actions>
</Task>
`;
}

export function systemdUnit(input:{executable:string;arguments:string[]}):string{
  const quote=(v:string)=>/[\s"'\\$%]/.test(v)?'"'+v.replace(/[\\"]/g,'\\$&').replace(/\$/g,'$$$$').replace(/%/g,'%%')+'"':v;
  return `[Unit]
Description=insight-cli hub
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${[input.executable,...input.arguments].map(quote).join(' ')}
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
`;
}

export function launchdPlist(input:{label:string;executable:string;arguments:string[]}):string{
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>${xml(input.label)}</string>
  <key>ProgramArguments</key>
  <array>
${[input.executable,...input.arguments].map(v=>`    <string>${xml(v)}</string>`).join('\n')}
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><false/>
  <key>ProcessType</key><string>Background</string>
</dict>
</plist>
`;
}

const failed=(action:string,r:{stdout:string;stderr:string})=>hubError('hub.unavailable',`${action} failed: ${(r.stderr||r.stdout).trim().slice(0,1000)}`);

export class WindowsAutostart implements Autostart {
  readonly mechanism='Task Scheduler';
  constructor(readonly name:string,private readonly run:Exec=exec,private readonly command=hubCommandLine){}
  async probe():Promise<AutostartState>{
    const r=await this.run('schtasks.exe',['/Query','/TN',this.name,'/XML','ONE']);
    if(r.code!==0)return {installed:false,name:this.name,mechanism:this.mechanism};
    return {installed:true,at:/<BootTrigger/.test(r.stdout)?'boot':'logon',name:this.name,mechanism:this.mechanism};
  }
  async install(at:AutostartAt,extra:string[]=[]){
    const user=(process.env.USERDOMAIN?process.env.USERDOMAIN+'\\':'')+userInfo().username,{executable,arguments:base}=this.command(),args=[...base,...extra];
    const file=join(tmpdir(),'insight-hub-task-'+randomUUID()+'.xml');
    await writeFile(file,Buffer.concat([Buffer.from([0xff,0xfe]),Buffer.from(windowsTaskXml({at,user,executable,arguments:args}),'utf16le')]));
    try{const r=await this.run('schtasks.exe',['/Create','/TN',this.name,'/XML',file,'/F']);
      if(r.code!==0)throw failed(at==='boot'?'Registering the boot task (needs an elevated shell once)':'Registering the logon task',r);}
    finally{await rm(file,{force:true});}
    return {installed:true,at,name:this.name,mechanism:this.mechanism} satisfies AutostartState;
  }
  async uninstall():Promise<AutostartState>{
    const r=await this.run('schtasks.exe',['/Delete','/TN',this.name,'/F']);
    // A failed removal of a task that does not exist is no failure: nothing was registered.
    if(r.code!==0&&(await this.probe()).installed)throw failed('Removing the task',r);
    return {installed:false,name:this.name,mechanism:this.mechanism};
  }
  async start(){const r=await this.run('schtasks.exe',['/Run','/TN',this.name]);if(r.code!==0)throw failed('Starting the hub task',r);}
}

export class SystemdAutostart implements Autostart {
  readonly mechanism='systemd user unit';
  constructor(readonly name:string,private readonly run:Exec=exec,private readonly command=hubCommandLine,private readonly home=homedir()){}
  get unit(){return this.name+'.service';}
  get file(){return join(process.env.XDG_CONFIG_HOME||join(this.home,'.config'),'systemd','user',this.unit);}
  async probe():Promise<AutostartState>{
    const enabled=await this.run('systemctl',['--user','is-enabled',this.unit]);
    if(enabled.code!==0||enabled.stdout.trim()!=='enabled')return {installed:false,name:this.name,mechanism:this.mechanism};
    const linger=await this.run('loginctl',['show-user',userInfo().username,'--property=Linger','--value']);
    return {installed:true,at:linger.stdout.trim()==='yes'?'boot':'logon',name:this.name,mechanism:this.mechanism};
  }
  async install(at:AutostartAt,extra:string[]=[]){
    const {executable,arguments:args}=this.command();
    await mkdir(dirname(this.file),{recursive:true});await writeFile(this.file,systemdUnit({executable,arguments:[...args,...extra]}));
    for(const args of [['--user','daemon-reload'],['--user','enable',this.unit]]){const r=await this.run('systemctl',args);if(r.code!==0)throw failed('systemctl '+args.join(' '),r);}
    if(at==='boot'){const r=await this.run('loginctl',['enable-linger',userInfo().username]);if(r.code!==0)throw failed('loginctl enable-linger',r);}
    return {installed:true,at,name:this.name,mechanism:this.mechanism} satisfies AutostartState;
  }
  async uninstall():Promise<AutostartState>{
    await this.run('systemctl',['--user','disable',this.unit]);await rm(this.file,{force:true});await this.run('systemctl',['--user','daemon-reload']);
    return {installed:false,name:this.name,mechanism:this.mechanism};
  }
  async start(){const r=await this.run('systemctl',['--user','start',this.unit]);if(r.code!==0)throw failed('Starting the hub unit',r);}
}

export class LaunchdAutostart implements Autostart {
  readonly mechanism='launchd LaunchAgent';
  constructor(readonly name:string,private readonly run:Exec=exec,private readonly command=hubCommandLine,private readonly home=homedir(),private readonly uid=userInfo().uid){}
  get label(){return 'com.insight-cli.'+this.name;}
  get file(){return join(this.home,'Library','LaunchAgents',this.label+'.plist');}
  async probe():Promise<AutostartState>{
    const present=await stat(this.file).then(s=>s.isFile(),()=>false);
    return present?{installed:true,at:'logon',name:this.name,mechanism:this.mechanism}:{installed:false,name:this.name,mechanism:this.mechanism};
  }
  async install(at:AutostartAt,extra:string[]=[]){
    if(at==='boot')throw hubError('hub.invalid','macOS supports only --at logon (a LaunchAgent).');
    const {executable,arguments:args}=this.command();
    await mkdir(dirname(this.file),{recursive:true});await writeFile(this.file,launchdPlist({label:this.label,executable,arguments:[...args,...extra]}));
    await this.run('launchctl',['bootout',`gui/${this.uid}/${this.label}`]);
    const r=await this.run('launchctl',['bootstrap',`gui/${this.uid}`,this.file]);if(r.code!==0)throw failed('launchctl bootstrap',r);
    return {installed:true,at:'logon',name:this.name,mechanism:this.mechanism} satisfies AutostartState;
  }
  async uninstall():Promise<AutostartState>{
    await this.run('launchctl',['bootout',`gui/${this.uid}/${this.label}`]);await rm(this.file,{force:true});
    return {installed:false,name:this.name,mechanism:this.mechanism};
  }
  async start(){const r=await this.run('launchctl',['kickstart',`gui/${this.uid}/${this.label}`]);if(r.code!==0)throw failed('Starting the LaunchAgent',r);}
}

export function platformAutostart(name=autostartName(),platform=process.platform,run:Exec=exec):Autostart{
  if(platform==='win32')return new WindowsAutostart(name,run);
  if(platform==='darwin')return new LaunchdAutostart(name,run);
  return new SystemdAutostart(name,run);
}
