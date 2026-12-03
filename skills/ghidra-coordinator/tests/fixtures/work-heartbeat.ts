import {Workspace} from '../../src/workspace.js';
import {WorkStore} from '../../src/work/store.js';
const workspace=new Workspace(process.argv[2]!,'default'),store=new WorkStore(workspace);
const task=process.argv[3]!,worker=process.argv[4]!,fence=Number(process.argv[5]);let serial=0;
process.send?.({ready:true});
process.on('message',message=>{
  if(message==='stop'){store.close();workspace.close();process.disconnect?.();return;}
  try{const id='heartbeat-'+worker+'-'+(++serial);
    const result=store.mutate('heartbeat',{task,worker,fence,serial},id,()=>store.heartbeat(task,worker,fence,3600));
    process.send?.({ok:true,revision:result.revision});
  }catch(error){process.send?.({ok:false,message:String(error)});}
});
