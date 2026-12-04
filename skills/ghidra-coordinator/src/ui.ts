// GUI of a working copy (#161 wave 2): the context's worker runs in GUI mode and the GhidraMCP plugin serves the
// tool. A UI command switches a headless context to GUI first (the worker saves and restarts on the same copy).
import {command,Permission,type CommandContext,type CommandDefinition} from '@eyeauras/cli-factory';
import type {Coordinator,Scope} from './core/coordinator.js';
import {selectedOptions} from './arguments.js';
import {address,helperScript,markedLine,number,scope} from './research.js';
import {fail,object,text} from './model.js';
import {uiResult} from './ui-results.js';

const paths={cursor:'/get_ui_cursor',tools:'/tool/running_tools',goto:'/tool/goto_address',prompt_policy:'/prompt_policy'} as const;
type Operation=keyof typeof paths|'plugins_list'|'plugins_set';

export class UserInterface {
  constructor(private readonly core:Coordinator){}
  async call(s:Scope,operation:Operation,p:Record<string,unknown>={}):Promise<Record<string,unknown>>{
    await this.core.setMode(s,'gui');
    return this.core.withWorker(s,async worker=>{
      const program=worker.program??'/'+s.target+'.bin';
      if(operation==='plugins_list'||operation==='plugins_set')
        return markedLine(await helperScript(worker,'InsightPlugins',Buffer.from(JSON.stringify({...p,operation:operation==='plugins_list'?'list':'set'})).toString('base64')),'INSIGHT_PLUGINS:');
      const value=await worker.request(operation==='cursor'||operation==='tools'?'GET':'POST',paths[operation],operation==='cursor'?{type:'all'}:p);
      const result=object(uiResult(operation,p,value,s,program,s.target,program.slice(program.lastIndexOf('/')+1)));
      if(operation==='goto'){
        const cursor=object(uiResult('cursor',{},await worker.request('GET',paths.cursor,{type:'all'}),s,program,s.target)),at=object(cursor.address);
        if(address(at.address)!==address(p.address))fail('partial','The cursor did not reach the requested address.',{...s,cursor:at});
      }
      return result;
    });
  }
}

export function uiCommands(service:(c:CommandContext)=>UserInterface):CommandDefinition[]{
  return [command('ui','Inspect and control the context GUI (switches the context to GUI mode)',[
    command('cursor','Read the focused address, function, selection and program',async({options:o},c)=>{
      const type=text(o.type);if(!['all','address','function','selection','program'].includes(type))fail('invalid','Cursor type must be all, address, function, selection or program.');
      const s=scope(o),value=await service(c).call(s,'cursor');
      return {...s,value:type==='all'?value:{[type]:value[type],...(value[type]===null?{reason:value[type+'_unavailable']}:{})}};
    },{permission:Permission.ReadOnly,options:[...selectedOptions,{flags:'--type <facet>',description:'Cursor facet or all',defaultValue:'all'}]}),
    command('tools','Read the tools of the context GUI',async({options:o},c)=>({...scope(o),value:await service(c).call(scope(o),'tools')}),{permission:Permission.ReadOnly,options:selectedOptions}),
    command('goto','Navigate the GUI to an address and verify the cursor',async({options:o},c)=>({...scope(o),state:'applied',value:await service(c).call(scope(o),'goto',{address:address(o.address)})}),
      {permission:Permission.Update,options:[...selectedOptions,{flags:'--address <address>',description:'Explicit address',required:true}]}),
    command('prompt-policy','Read or temporarily control the GUI prompt policy',async({options:o},c)=>{
      const action=text(o.action);if(!['status','enable','disable'].includes(action))fail('invalid','Prompt policy action must be status, enable or disable.');
      return {...scope(o),value:await service(c).call(scope(o),'prompt_policy',{action,reason:text(o.reason,512),seconds:number(o.seconds,300,1)})};
    },{permission:Permission.Update,options:[...selectedOptions,{flags:'--action <action>',description:'status, enable or disable',defaultValue:'status'},
      {flags:'--reason <text>',description:'Policy reason',defaultValue:'automation'},{flags:'--seconds <count>',description:'Duration (1–300 seconds)',defaultValue:120}]}),
  ]),command('plugins','Plugins of managed extension modules in the context GUI',[
    command('list','Read enabled managed plugins in the GUI tool',async({options:o},c)=>({...scope(o),value:await service(c).call(scope(o),'plugins_list')}),{permission:Permission.ReadOnly,options:selectedOptions}),
    command('set','Enable or disable one managed plugin with readback',async({options:o},c)=>{
      if(o.enabled!=='true'&&o.enabled!=='false')fail('invalid','enabled must be true or false.');
      return {...scope(o),state:'applied',value:await service(c).call(scope(o),'plugins_set',{plugin:text(o.plugin,512),enabled:o.enabled==='true'})};
    },{permission:'Destructive',options:[...selectedOptions,{flags:'--plugin <class>',description:'Managed plugin ID from extensions capabilities',required:true},{flags:'--enabled <boolean>',description:'true or false',required:true}]}),
  ])];
}
