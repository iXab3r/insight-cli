import type {Workspace,Scope} from './workspace.js';
import {fail} from './model.js';

/**
 * What an unresolved outcome blocks and the one command that reconciles it. Opening the owning context reconciles
 * every outcome its proofs establish; an outcome they cannot establish keeps its work in that context, and research
 * continues in a new session. The publication of another session blocks the target lane and is named as such.
 */
export function unresolvedGuidance(workspace:Workspace,scope:Scope){
  const requests=workspace.unresolved(scope).map(request=>({id:request.id,...(request.callerId?{requestId:request.callerId}:{}),operation:request.operation,state:request.state}));
  const publication=workspace.activePublication(scope.target),owner=publication?{session:publication.session,target:publication.target}:scope;
  return {session:scope.session,target:scope.target,unresolvedRequests:requests,
    ...(publication?{publication:{id:publication.id,session:publication.session,state:publication.state}}:{}),
    next:{reconcile:`insight-cli ghidra open --target ${owner.target} --session ${owner.session}`,inspect:`insight-cli sessions status ${owner.session} --target ${owner.target}`,
      continueElsewhere:`insight-cli ghidra open --target ${scope.target} --session new`}};
}

/** Refuse with the unresolved outcome, the reconciling command and how to keep working meanwhile. */
export function failUnresolved(workspace:Workspace,scope:Scope,message:string):never{
  const detail=unresolvedGuidance(workspace,scope);
  fail('blocked',`${message} Run \`${detail.next.reconcile}\` to reconcile it; it settles every outcome it can prove. `+
    `An outcome that stays unresolved keeps its work in that context (nothing is lost); continue meanwhile with \`${detail.next.continueElsewhere}\`.`,detail);
}
