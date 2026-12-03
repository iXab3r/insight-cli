import {execFileSync} from 'node:child_process';

let resolved;
/**
 * Absolute path of a verified Python 3.9+ interpreter. `python3` on Windows is usually the Microsoft Store
 * alias stub, so Windows prefers the `py -3` launcher. INSIGHT_PYTHON overrides the search.
 */
export function python(){
  if(resolved)return resolved;
  const candidates=process.env.INSIGHT_PYTHON?[[process.env.INSIGHT_PYTHON,[]]]:
    process.platform==='win32'?[['py',['-3']],['python',[]],['python3',[]]]:[['python3',[]],['python',[]]];
  for(const [executable,prefix] of candidates){
    try{
      const path=execFileSync(executable,[...prefix,'-I','-c','import sys;assert sys.version_info>=(3,9);print(sys.executable)'],
        {encoding:'utf8',stdio:['ignore','pipe','ignore'],timeout:30000,windowsHide:true}).trim();
      if(path)return resolved=path;
    }catch{/* Try the next candidate. */}
  }
  throw new Error('Python 3.9 or newer was not found; set INSIGHT_PYTHON to its executable.');
}
