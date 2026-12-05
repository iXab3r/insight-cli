import {runTool,type RunContext} from './tool-runtime/run.js';
import {javaClasspathArguments} from './tool-runtime/java-arguments.js';
import { createHash, randomUUID } from 'node:crypto';
import { readFile, writeFile, readdir, mkdir, open, rename, rm, realpath, stat } from 'node:fs/promises';
import { basename, delimiter, dirname, isAbsolute, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fail, stable, text } from './model.js';
import {managedExtensions,extensionJvmArguments} from './extensions.js';
import {runtimeValues} from './runtime-selection.js';
import {nativeMergeSources,nativeMergePatchesKey} from './native-merge-patches.js';
import {runtimeIdentity} from './runtime-identity.js';

export interface NativeInputs {
  java: string; ghidraHome: string; mcpJar: string; jars: string[]; classpath: string;
  ghidraVersion: string;
  /** runtimeIdentity: what clients and the hub's Ghidra Server must share. */
  fingerprint: string;
  /** Managed extension modules on the classpath (names and the identities recorded when they were added). */
  extensions?:{name:string;sha256:string}[];
  debuggerWheels:string[];
  extensionRoots?:string[];serverClasspath?:string;
}
/** Identity of the bundled GhidraMCP bridge, used to name managed installations. Never checked against the file. */
export const pinnedMcpJar = 'f4a9272e911466ed774c8cf73bc1adf1daef6009d895fda57aa0b28522fcdf32';
export const packagedMcpJar=fileURLToPath(new URL('../../runtime/GhidraMCP-7.0.0.jar',import.meta.url));
/** Ghidra has its own cache/settings overrides in addition to Java's home/tmp properties. */
export const nativeJvmDirectories=(root:string)=>['-Duser.home='+root,'-Djava.io.tmpdir='+root,
  '-Dapplication.cachedir='+join(root,'cache'),'-Dapplication.settingsdir='+join(root,'settings'),'-Dapplication.tempdir='+root];
const run = promisify(execFile);
export async function moduleJars(home: string): Promise<string[]> {
  const jars: string[] = [];
  async function collect(folder: string): Promise<void> {
    for (const entry of (await readdir(folder, {withFileTypes: true})).sort((a,b) => a.name<b.name?-1:a.name>b.name?1:0)) {
      const path = join(folder, entry.name);
      if (entry.isDirectory() && entry.name !== 'data') await collect(path);
      else if (entry.isFile() && entry.name.endsWith('.jar') && basename(folder) === 'lib') jars.push(path);
    }
  }
  await collect(join(home, 'Ghidra'));
  return jars;
}
export {runtimeIdentity,installationHash} from './runtime-identity.js';
/** Java major version from the JDK's `release` file; only when it is absent is `java --version` asked. */
async function javaMajor(java:string,c?:RunContext):Promise<number|undefined>{
  const release=await readFile(join(dirname(dirname(java)),'release'),'utf8').catch(()=>'');
  const recorded=/^JAVA_VERSION="?(\d+)/m.exec(release)?.[1];
  if(recorded)return Number(recorded);
  let jdk;
  try { jdk = c?await runTool(c,{tool:'ghidra',role:'java-version',executable:java,arguments:['--version'],timeoutMs:10000,maxOutputBytes:16384}):await run(java,['--version'],{timeout:10000,maxBuffer:16384}); }
  catch { fail('configuration', 'Configured Java executable could not be run.'); }
  const major=/^(?:openjdk|java) (\d+)/m.exec(jdk.stdout+'\n'+jdk.stderr)?.[1];
  return major?Number(major):undefined;
}
export async function nativeInputs(values: Record<string, unknown>,directory?:string,c?:RunContext): Promise<NativeInputs> {
  if(directory)values=runtimeValues(c?.appArguments.AppDataDirectory??dirname(directory),values,typeof values.analysisDirectory==='string'?values.analysisDirectory:undefined);
  if(!values.java||!values.ghidraHome)fail('configuration','Ghidra is not installed. Run insight-cli ghidra install, or supply external runtime paths.');
  const requested = [text(values.java, 4096), text(values.ghidraHome, 4096), text(values.mcpJar??packagedMcpJar, 4096)];
  if (!requested.every(isAbsolute)) fail('configuration', 'Configure absolute Java, Ghidra home and GhidraMCP jar paths.');
  const [java, ghidraHome, mcpJar] = await Promise.all(requested.map(path => realpath(path))) as [string,string,string];
  const fingerprint=runtimeIdentity(ghidraHome),ghidraVersion=fingerprint.slice('ghidra-'.length);
  if (ghidraVersion !== '12.1.2') fail('configuration', 'This build requires Ghidra 12.1.2.');
  if (await javaMajor(java,c) !== 21) fail('configuration', 'A Java 21 JDK is required.');
  if (!(await stat(join(dirname(java), 'javac' + (process.platform === 'win32' ? '.exe' : ''))).catch(()=>undefined))?.isFile())
    fail('configuration', 'Java must come from a JDK with javac.');
  const modules=await managedExtensions(directory);
  const extraJars=modules.flatMap(m=>m.files.filter(f=>/^lib\/[^/]+\.jar$/.test(f.name)).map(f=>join(m.root,f.name)));
  const baseJars=[mcpJar,...await moduleJars(ghidraHome)],jars=[...baseJars,...extraJars];
  const debug=join(ghidraHome,'Ghidra','Debug'),debuggerWheels=[
    join(debug,'Debugger-rmi-trace/pypkg/dist/protobuf-6.31.0-py3-none-any.whl'),
    join(debug,'Debugger-rmi-trace/pypkg/dist/ghidratrace-12.1-py3-none-any.whl'),
    join(debug,'Debugger-agent-lldb/pypkg/dist/ghidralldb-12.1-py3-none-any.whl')];
  return {java, ghidraHome, mcpJar, jars, classpath: jars.join(delimiter), ghidraVersion, fingerprint,debuggerWheels,extensionRoots:modules.map(m=>m.root),
    extensions:modules.map(m=>({name:m.name,sha256:m.sha256})),serverClasspath:baseJars.join(delimiter)};
}

async function helperSources(){
  const sources = fileURLToPath(new URL('../../references/native/', import.meta.url));
  // The repository probe beside the helpers is compiled while it exists (#161 removes the old server code).
  const probe=await stat(join(sources,'../InsightRepositoryProbe.java')).then(()=>['../InsightRepositoryProbe.java'],()=>[]);
  const names = [...(await readdir(sources)).filter(name => name.endsWith('.java')), ...probe].sort();
  if (!names.length) fail('configuration', 'Installed package omitted its native helper sources.');
  // Each source is read once: the bytes that are hashed are the bytes that are compiled.
  const hashes:string[] = [],contents:Buffer[]=[];
  for (const name of names) {const bytes=await readFile(join(sources, name));contents.push(bytes);hashes.push(createHash('sha256').update(bytes).digest('hex'));}
  return {names,hashes,contents};
}
const sourcesKey=(names:string[],hashes:string[])=>createHash('sha256').update(stable([names,hashes])).digest('hex');
/**
 * Identity of this package's helper sources as they are on disk now (never cached: a package can be replaced
 * under a running owner). Compiled helper classes record the identity of the sources they were compiled from,
 * and a worker runs its precompiled helper scripts only for a caller with that same identity.
 */
export async function helperSourcesKey():Promise<string>{const {names,hashes}=await helperSources();return sourcesKey(names,hashes);}
/** Compile packaged helper sources against the selected installation, never an author checkout. */
export async function nativeHelpers(directory: string, inputs: NativeInputs,c?:RunContext): Promise<string> {
  const {names,hashes,contents}=await helperSources();
  // Compiled classes depend on the Ghidra version and classpath, the helper sources and the merge patches; Ghidra's own
  // sources are read only when compiling.
  const key = createHash('sha256').update(stable([inputs.fingerprint, inputs.java, inputs.classpath, inputs.extensions??[], names, hashes, await nativeMergePatchesKey()])).digest('hex');
  const parent = join(directory, 'native-helpers'); await mkdir(parent, {recursive: true, mode: 0o700});
  const classes = join(parent, key);
  try { if (await readFile(join(classes, 'complete'), 'utf8') === key) return classes; }
  catch (error) { if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error; }
  const temporary = join(parent, 'compiling-' + randomUUID()); await mkdir(temporary, {mode: 0o700});
  try {
    const mergeSources=await nativeMergeSources(inputs.ghidraHome);
    const patched:string[]=[];
    for(const item of mergeSources){const path=join(temporary,'sources',item.name);await mkdir(dirname(path),{recursive:true});await writeFile(path,item.source,{flag:'wx'});patched.push(path);}
    const packaged:string[]=[];await mkdir(join(temporary,'package-sources'),{mode:0o700});
    for(const [index,name] of names.entries()){const path=join(temporary,'package-sources',basename(name));await writeFile(path,contents[index]!,{flag:'wx'});packaged.push(path);}
    await writeFile(join(temporary,'native-merge-provenance.json'),stable(mergeSources.map(({source,...item})=>item)),{flag:'wx'});
    const executable=join(dirname(inputs.java),'javac'+(process.platform==='win32'?'.exe':'')),args=['-proc:none','-cp',inputs.classpath,'-d',temporary,...packaged,...patched];
    if(c)await runTool(c,{tool:'ghidra',role:'compile-helpers',installation:inputs.fingerprint,executable,arguments:args,timeoutMs:60000,maxOutputBytes:262144});
    else await run(executable,await javaClasspathArguments(temporary,'ghidra',executable,args),{timeout:60000,maxBuffer:262144});
    // Recorded from the very hashes that name this directory: the worker compares a caller's sources with it.
    await writeFile(join(temporary,'helper-sources'),sourcesKey(names,hashes),{flag:'wx',mode:0o600});
    const complete = await open(join(temporary, 'complete'), 'wx', 0o600);
    try { await complete.writeFile(key); await complete.sync(); } finally { await complete.close(); }
    try { await rename(temporary, classes); }
    catch (error) {
      if (!['EEXIST', 'ENOTEMPTY'].includes((error as NodeJS.ErrnoException).code ?? '') || await readFile(join(classes, 'complete'), 'utf8') !== key) throw error;
    }
    return classes;
  } catch (error) {
    await writeFile(join(parent, 'compilation-' + key + '.log'), String((error as {stderr?:string}).stderr ?? 'Native compilation failed'), {mode:0o600});
    fail('configuration', 'Native helper compilation failed against the configured runtime; diagnostics remain in owned profile storage.');
  }
  finally { await rm(temporary, {recursive: true, force: true}); }
}

export const nativeExtensionArguments=(inputs:NativeInputs)=>extensionJvmArguments(inputs.extensionRoots??[]);
