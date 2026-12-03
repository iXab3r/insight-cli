import {type DatabaseSync} from 'node:sqlite';
import {type Task,fail,identifier} from './model.js';

interface Clock {firstClaim?:number; claim?:number; submitted?:number}
interface Verdict {review:Task; approved:boolean}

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
  const clocks=new Map<string,Clock>(authors.map(t=>[t.id,{}]));
  const wanted=new Map<string,Map<number,Verdict|undefined>>();
  for(const task of authors)for(const id of task.functions){
    const versions=wanted.get(id)??new Map();
    versions.set(task.versions[id]!+1,undefined);
    wanted.set(id,versions);
  }
  for(const row of db.prepare("SELECT data FROM tasks WHERE project=? AND status='submitted' AND json_extract(data,'$.kind')='review' ORDER BY rowid").iterate(project)){
    const review=JSON.parse(String(row.data)) as Task;
    const result=review.result as {decisions:{id:string;approved:boolean}[]};
    for(const decision of result.decisions){
      const versions=wanted.get(decision.id),version=review.versions[decision.id]!;
      if(!versions?.has(version))continue;
      versions.set(version,{review,approved:decision.approved});
      clocks.set(review.id,{});
    }
  }
  for(const row of db.prepare("SELECT kind,data FROM events WHERE project=? AND kind IN ('task.claimed','reconstruction.submitted','review.submitted') ORDER BY seq").iterate(project)){
    const event=JSON.parse(String(row.data)),clock=clocks.get(event.task);
    if(!clock)continue;
    if(row.kind==='task.claimed'){clock.firstClaim??=event.at;clock.claim=event.at;}
    else clock.submitted=event.at;
  }
  const elapsed=(start?:number,end?:number)=>start===undefined||end===undefined?null:end-start;
  let start:number|undefined,end:number|undefined,complete=true;
  const rows=authors.flatMap(task=>task.functions.map(id=>{
    const author=clocks.get(task.id)!;
    const verdict=author.submitted===undefined?undefined:wanted.get(id)?.get(task.versions[id]!+1);
    const review=verdict&&clocks.get(verdict.review.id);
    if(author.firstClaim!==undefined)start=Math.min(start??Infinity,author.firstClaim);
    if(review?.submitted===undefined)complete=false;
    else end=Math.max(end??-Infinity,review.submitted);
    return {function:id,authorTask:task.id,authorStatus:task.status,reviewTask:verdict?.review.id??null,
      authorMs:elapsed(author.claim,author.submitted),waitForCompletedReviewMs:elapsed(author.submitted,review?.claim),
      reviewMs:elapsed(review?.claim,review?.submitted),toDecisionMs:elapsed(author.firstClaim,review?.submitted),
      approved:verdict?.approved??null,decisionAt:review?.submitted??null};
  }));
  const byFunction=new Map<string,{firstVerdict:boolean;firstDecisionAt:number;firstApprovalAt:number|null}>();
  for(const row of rows.filter(r=>r.decisionAt!==null).sort((a,b)=>a.decisionAt!-b.decisionAt!)){
    const summary=byFunction.get(row.function)??{firstVerdict:row.approved!,firstDecisionAt:row.decisionAt!,firstApprovalAt:null};
    if(row.approved)summary.firstApprovalAt??=row.decisionAt;
    byFunction.set(row.function,summary);
  }
  const queue=db.prepare("SELECT json_extract(data,'$.kind') AS kind,status,count(*) AS count FROM tasks WHERE project=? AND status IN ('queued','leased') GROUP BY kind,status ORDER BY kind,status").all(project);
  return {rows,queue,selectedTasks:authors.length,batchToDecisionMs:complete?elapsed(start,end):null,byFunction:Object.fromEntries(byFunction)};
}
