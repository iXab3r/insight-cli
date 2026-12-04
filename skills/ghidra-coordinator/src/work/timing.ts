import {type DatabaseSync} from 'node:sqlite';
import {type Task,fail,identifier} from './model.js';

interface Clock {firstClaim?:number; claim?:number; submitted?:number}
interface Verdict {reviewTask:string; clock:Clock; approved:boolean}

// Report only the selected reconstruction attempts. A review names a version for
// each function separately, even when author and reviewer grouped them differently.
export function timingReport(db:DatabaseSync,project:string,selected?:string[]) {
  if(selected&&(!selected.length||selected.length>100||new Set(selected).size!==selected.length))
    fail('invalid','Select 1 to 100 distinct reconstruction task IDs.');
  const taskQuery=db.prepare('SELECT data FROM tasks WHERE project=? AND id=? AND json_extract(data,\'$.kind\')=\'reconstruct\'');
  const authors:Task[]=selected?selected.map(id=>{
    const row=taskQuery.get(project,identifier(id));
    if(!row)fail('notFound','Reconstruction task is absent from this project: '+id);
    return JSON.parse(String(row.data));
  }):db.prepare("SELECT data FROM tasks WHERE project=? AND json_extract(data,'$.kind')='reconstruct' ORDER BY rowid DESC LIMIT 10")
    .all(project).reverse().map(row=>JSON.parse(String(row.data)));
  const taskEvents=db.prepare(`SELECT kind,json_extract(data,'$.at') AS at FROM events
    WHERE project=? AND json_extract(data,'$.task')=? AND kind IN ('task.claimed','reconstruction.submitted','review.submitted') ORDER BY seq`);
  const clocks=new Map<string,Clock>();
  function taskClock(id:string){
    const cached=clocks.get(id);
    if(cached)return cached;
    const clock:Clock={};
    for(const row of taskEvents.iterate(project,id)){
      if(row.kind==='task.claimed'){clock.firstClaim??=Number(row.at);clock.claim=Number(row.at);}
      else clock.submitted=Number(row.at);
    }
    clocks.set(id,clock);
    return clock;
  }
  // Version history identifies the originating request, including comparisons
  // and explicit reopenings between author submission and independent review.
  // Unary + drops the TEXT column affinity without changing the request value;
  // SQLite can then seek both parts of the JSON expression index.
  const history=db.prepare(`SELECT e.kind,json_extract(e.data,'$.task') AS task,
      json_extract(v.data,'$.review.approved') AS approved
    FROM function_versions v CROSS JOIN events e
    WHERE v.project=? AND v.id=? AND v.version>? AND e.project=v.project
      AND json_extract(e.data,'$.request')=+v.request AND e.kind IN ('reconstruction.submitted','review.submitted')
    ORDER BY v.version`);
  function decisions(task:Task,id:string){
    const found:Verdict[]=[];
    for(const row of history.iterate(project,id,task.versions[id]!+1)){
      if(row.kind==='reconstruction.submitted')break;
      const reviewTask=String(row.task);
      found.push({reviewTask,clock:taskClock(reviewTask),approved:row.approved===1});
    }
    return found;
  }
  const elapsed=(start?:number,end?:number)=>start===undefined||end===undefined?null:end-start;
  let start:number|undefined,end:number|undefined,complete=true;
  const rows=authors.flatMap(task=>task.functions.map(id=>{
    const author=taskClock(task.id);
    const history=author.submitted===undefined?[]:decisions(task,id),verdict=history[0];
    const review=verdict?.clock;
    if(author.firstClaim!==undefined)start=Math.min(start??Infinity,author.firstClaim);
    if(review?.submitted===undefined)complete=false;
    else end=Math.max(end??-Infinity,review.submitted);
    return {function:id,authorTask:task.id,authorStatus:task.status,reviewTask:verdict?.reviewTask??null,
      authorMs:elapsed(author.claim,author.submitted),waitForCompletedReviewMs:elapsed(author.submitted,review?.claim),
      reviewMs:elapsed(review?.claim,review?.submitted),toDecisionMs:elapsed(author.firstClaim,review?.submitted),
      approved:verdict?.approved??null,decisionAt:review?.submitted??null,firstApprovalAt:history.find(v=>v.approved)?.clock.submitted??null};
  }));
  const byFunction=new Map<string,{firstVerdict:boolean;firstDecisionAt:number;firstApprovalAt:number|null}>();
  for(const row of rows.filter(r=>r.decisionAt!==null).sort((a,b)=>a.decisionAt!-b.decisionAt!)){
    const summary=byFunction.get(row.function)??{firstVerdict:row.approved!,firstDecisionAt:row.decisionAt!,firstApprovalAt:null};
    if(row.firstApprovalAt!==null)summary.firstApprovalAt=Math.min(summary.firstApprovalAt??Infinity,row.firstApprovalAt);
    byFunction.set(row.function,summary);
  }
  const queue=db.prepare("SELECT json_extract(data,'$.kind') AS kind,status,count(*) AS count FROM tasks WHERE project=? AND status IN ('queued','leased') GROUP BY kind,status ORDER BY kind,status").all(project);
  // Discovery is timed on its own: it has no review and changes no function. Its claim comes from the indexed events
  // above (the predicate stays equal to the partial index); its end is the time retained with its report.
  const discovery=db.prepare("SELECT data FROM tasks WHERE project=? AND json_extract(data,'$.kind')='discover' ORDER BY rowid DESC LIMIT 10")
    .all(project).reverse().map(row=>{const task=JSON.parse(String(row.data)) as Task,clock=taskClock(task.id),result=(task.result??{}) as Record<string,unknown>;
      const submittedAt=typeof result.submittedAt==='number'?result.submittedAt:undefined;
      return {task:task.id,status:task.status,roots:task.functions.length,scope:task.discover,discoverMs:elapsed(clock.claim,submittedAt),
        visited:result.visited??null,frontier:result.frontier??null};});
  return {rows,queue,selectedTasks:authors.length,batchToDecisionMs:complete?elapsed(start,end):null,byFunction:Object.fromEntries(byFunction),discovery};
}
