// Ghidra features that depended on the removed per-profile contexts (#161). They keep their command names and
// fail with `not_available` until they are rebuilt on the hub core.
import {command,Permission,type CommandDefinition} from '@eyeauras/cli-factory';
import {fail} from './model.js';

/** Leaves under `ghidra` that are not available in this build. Paths already present are skipped. */
export const unavailableLeaves:readonly string[]=[
  'archive ingest-function','archive ingest-program','changes compare',
  'debugger dynamic-to-static','debugger interrupt','debugger launch','debugger launch-offers','debugger list-breakpoints','debugger modules',
  'debugger object-values','debugger objects','debugger read-memory','debugger registers','debugger remove-breakpoint','debugger resume',
  'debugger schedule','debugger set-breakpoint','debugger stack-trace','debugger static-to-dynamic','debugger status','debugger step',
  'debugger timeline','debugger traces','debugger write-memory','debugger write-register',
  'diagnostics lifecycle','diagnostics timings','extensions capabilities','formats export','formats exporters','formats loaders',
  'libraries bsim-query','libraries build-bsim','libraries build-fid','libraries fid-query','plugins list','plugins set','program export',
  'save-all','sync-policy get','sync-policy set','types archive-export','ui cursor','ui goto','ui prompt-policy','ui tools',
  'version-tracking create','version-tracking decide','version-tracking list','version-tracking markup','version-tracking matches',
];
const message=(path:string)=>'ghidra '+path+' is not available in this build; returns in wave 2.';
function leaf(path:string):CommandDefinition {
  const name=path.split(' ').at(-1)!;
  return command(name,'Not available in this build (returns in wave 2)',()=>fail('notAvailable',message(path)),{permission:Permission.ReadOnly,
    options:[{flags:'--session <id>',description:'Research session'},{flags:'--target <id>',description:'Hub target'}]});
}
/** Not-available leaves missing from the `ghidra` children, grouped for extendQueries. */
export function unavailableCommands(existing:readonly CommandDefinition[]):CommandDefinition[] {
  const groups=new Map<string,CommandDefinition[]>(),singles:CommandDefinition[]=[];
  const present=(path:string[])=>{let rows:readonly CommandDefinition[]|undefined=existing;
    for(const part of path){const row:CommandDefinition|undefined=rows?.find(r=>r.name.split(' ')[0]===part);if(!row)return false;rows=row.children;}return true;};
  for(const path of unavailableLeaves){
    const parts=path.split(' ');if(present(parts))continue;
    if(parts.length===1){singles.push(leaf(path));continue;}
    const group=parts[0]!;groups.set(group,[...groups.get(group)??[],leaf(path)]);
  }
  return [...singles,...[...groups].map(([name,children])=>command(name,name+' (not available in this build; returns in wave 2)',children))];
}
