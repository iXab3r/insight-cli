#!/usr/bin/env node
// Agent lab (#203): a disposable profile over the built package (output/package), on an existing hub, for briefing
// weak agents with a task and nothing else. See docs/AGENT-LAB.md.
import {spawnSync} from 'node:child_process';
import {chmodSync,existsSync,mkdirSync,writeFileSync} from 'node:fs';
import {join,resolve} from 'node:path';
import {fileURLToPath} from 'node:url';

const root=resolve(fileURLToPath(new URL('..',import.meta.url))),bin=join(root,'output','package','dist','src','bin.js');
const usage=`Usage: node scripts/agent-lab.mjs setup --dir <dir> --hub <host:port> --java <java> --ghidra-home <dir> [--project <name>] [--import <file>]...
       node scripts/agent-lab.mjs brief --dir <dir>`;
const [action,...rest]=process.argv.slice(2),o={import:[]};
for(let i=0;i<rest.length;i+=2){const k=rest[i]?.replace(/^--/,'').replace(/-(.)/g,(_,c)=>c.toUpperCase()),v=rest[i+1];if(!k||v===undefined){console.error(usage);process.exit(2);}k==='import'?o.import.push(v):o[k]=v;}
if(!['setup','brief'].includes(action)||!o.dir){console.error(usage);process.exit(2);}
const dir=resolve(o.dir),windows=process.platform==='win32';
// The profile store, IPC and copies live under the lab directory; the hub is the shared one. Keep the path short:
// the IPC socket lives under it and macOS limits socket paths to 104 bytes.
const env=windows?{APPDATA:join(dir,'roaming'),LOCALAPPDATA:join(dir,'local')}:{HOME:join(dir,'home'),XDG_DATA_HOME:join(dir,'home','.local','share')};
const wrapper=join(dir,'bin',windows?'insight-cli.cmd':'insight-cli');

if(action==='setup'){
  if(!o.hub||!o.java||!o.ghidraHome){console.error(usage);process.exit(2);}
  if(!existsSync(bin)){console.error(`No built package at ${bin}: run dotnet run --project build.csproj -- --target=Compile.`);process.exit(1);}
  for(const d of [join(dir,'bin'),...Object.values(env)])mkdirSync(d,{recursive:true});
  writeFileSync(wrapper,windows?
    `@echo off\r\nsetlocal\r\n${Object.entries(env).map(([k,v])=>`set "${k}=${v}"`).join('\r\n')}\r\nnode "${bin}" %*\r\n`:
    `#!/bin/sh\n${Object.entries(env).map(([k,v])=>`${k}='${v}'`).join(' ')} exec node '${bin}' "$@"\n`);
  if(!windows)chmodSync(wrapper,0o755);
  const project=o.project??'agent-lab';
  for(const argv of [['profile','create','agent-lab','--project',project,'--java',o.java,'--ghidra-home',o.ghidraHome],['profile','set-default','agent-lab'],
    ['permissions','grant','Update'],['permissions','grant','Destructive'],['hub','config','set','--hub','remote','--remote',o.hub]])run(argv);
  for(const file of o.import){
    const opened=JSON.parse(run(['ghidra','open',resolve(file),'--session','new','--analysis','--json']));
    run(['ghidra','close','--session',opened.session,'--target',opened.target,'--release']);
    console.log(`imported ${opened.name}: ${opened.target}`);
  }
}
console.log(brief());

function run(argv){
  const r=spawnSync(process.execPath,[bin,...argv],{env:{...process.env,...env},encoding:'utf8'});
  if(r.status!==0){console.error(`insight-cli ${argv.join(' ')} failed:\n${r.stderr||r.stdout}`);process.exit(1);}
  return r.stdout;
}
function brief(){
  return `
Brief template (give the agent nothing else about the tool):

You are a reverse-engineering agent. Your tool is \`insight-cli\`. In this environment invoke it as \`${wrapper}\`
(that is the only difference from a normal install). Other agents work on the same Ghidra analysis at the same time.
Do not modify any files on disk; work only through the tool.

Task: <one concrete task on a target of hub project ${o.project??'agent-lab'}; say that the result must be visible to the
other agents and must not drop what they published>.

At the end report:
1. Every insight-cli command you ran, in order, with a few words on its outcome.
2. Everything that was confusing, missing, misleading or noisy: help texts, command outputs, errors, the skill text.
3. What you would change in the tool or its docs so the next agent gets there faster.
`;
}
