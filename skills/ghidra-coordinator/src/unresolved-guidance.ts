import {CliError} from '@eyeauras/cli-factory';
import type {Workspace,Scope} from './workspace.js';
import {fail,object} from './model.js';

/**
 * What an unresolved outcome blocks and what to do. Opening the owning context reconciles every outcome its proofs
 * establish. An outcome they cannot establish keeps the saved project and its journals. A context-local outcome
 * leaves the target free, so research continues in a new session; an unresolved publication or shared model holds
 * the whole target, so a new session of it waits too (other targets are unaffected).
 */
export function unresolvedGuidance(workspace:Workspace,scope:Scope){
  // Only the public identity of the owning context: a context record carries private checkout and snapshot fields.
  const publication=workspace.activePublication(scope.target),owner=publication?{session:publication.session,target:publication.target}:{session:scope.session,target:scope.target};
  // The outcomes of the owning context: a publication of another session is unresolved there, not here.
  const requests=workspace.unresolved(owner).map(request=>({id:request.id,...(request.callerId?{requestId:request.callerId}:{}),operation:request.operation,state:request.state}));
  let modelUnresolved=false;try{modelUnresolved=workspace.model(scope.target).state!=='ready';}catch{/* No shared model yet. */}
  const targetHeld=Boolean(publication)||modelUnresolved;
  const cli=cliPrefix(workspace);
  return {session:scope.session,target:scope.target,unresolvedRequests:requests,targetHeld,
    ...(publication?{publication:{id:publication.id,session:publication.session,state:publication.state}}:{}),
    // The profile is named: a fresh invocation without it can select another profile's workspace.
    next:{reconcile:`${cli} ghidra open --target ${owner.target} --session ${owner.session}`,inspect:`${cli} sessions status ${owner.session} --target ${owner.target}`,
      ...(targetHeld?{}:{continueElsewhere:`${cli} ghidra open --target ${scope.target} --session new`})},
    owner};
}
/** Follow-up argv (without the executable and profile) for the context that owns the unresolved outcome. */
export function ownerNext(detail:{owner:Scope}){
  return [['sessions','status',detail.owner.session,'--target',detail.owner.target],['ghidra','open','--target',detail.owner.target,'--session',detail.owner.session]];
}
type Guidance=ReturnType<typeof unresolvedGuidance>;
/** The profile is named: a fresh invocation without it can select another profile's workspace. */
export function cliPrefix(workspace:Workspace){return `insight-cli --profile ${workspace.profile}`;}

/** The advice sentence: reconcile (or, after a reconciliation that could not prove it, when to try again) and how to go on. */
export function unresolvedAdvice(detail:Guidance,reconciled=false){
  const first=reconciled
    ?`Reconciliation could not prove its outcome yet; inspect \`${detail.next.inspect}\` and run \`${detail.next.reconcile}\` again once the cause (for example low memory or a busy server) is gone.`
    :`Run \`${detail.next.reconcile}\` to reconcile it; it settles every outcome it can prove.`;
  const meanwhile=detail.next.continueElsewhere?`Continue meanwhile with \`${detail.next.continueElsewhere}\`.`
    :detail.publication?`The unresolved publication of session ${detail.publication.session} holds this target, so a new session of it waits as well; other targets are unaffected.`
    :'The shared model of this target is unresolved, so a new session of it waits as well; other targets are unaffected.';
  return `${first} The saved project and its journals are retained. ${meanwhile}`;
}

/** Refuse with the unresolved outcome, the reconciling command and how to keep working meanwhile. */
export function failUnresolved(workspace:Workspace,scope:Scope,message:string,reconciled=false):never{
  const detail=unresolvedGuidance(workspace,scope);
  fail('blocked',`${message} ${unresolvedAdvice(detail,reconciled)}`,detail);
}

/** An operation whose outcome was just recorded as unknown keeps its error code; it gains the same guidance. */
export function unknownOutcome(workspace:Workspace,scope:Scope,error:unknown):unknown{
  if(!(error instanceof CliError))return error;
  const detail=unresolvedGuidance(workspace,scope);
  return new CliError(`${error.message} Its outcome is recorded as unknown and is never repeated blindly. ${unresolvedAdvice(detail)}`,
    {code:error.code,cause:error,result:{...object(error.result??{}),...detail}});
}
