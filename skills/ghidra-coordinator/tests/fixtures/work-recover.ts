import {Workspace} from '../../src/workspace.js';
import {WorkStore} from '../../src/work/store.js';
const workspace=new Workspace(process.argv[2]!,'default'),store=new WorkStore(workspace);
try{
  const result=store.mutate('plan',{revision:2},'lost-ack',()=>{throw Error('Restart must recover, never rerun');});
  process.send?.({ok:true,result});
}catch(error){process.send?.({ok:false,message:String(error)});}
finally{store.close();workspace.close();process.disconnect?.();}
