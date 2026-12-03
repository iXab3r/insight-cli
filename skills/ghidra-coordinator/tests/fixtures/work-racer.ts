import {Workspace} from '../../src/workspace.js';
import {WorkStore} from '../../src/work/store.js';
const workspace=new Workspace(process.argv[2]!, 'default'),store=new WorkStore(workspace);
process.send?.({ready:true});
process.once('message',()=>{
  try{const task=process.argv[3]!,worker=process.argv[4]!;
    process.send?.({ok:true,result:store.mutate('claim',{task,worker},'race-'+worker,()=>store.claim(task,worker,60))});
  }catch(error){process.send?.({ok:false,code:(error as {code?:string}).code,message:String(error)});}
  finally{store.close();workspace.close();process.disconnect?.();}
});
