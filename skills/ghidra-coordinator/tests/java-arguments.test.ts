import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,mkdir,readFile,readdir,rm,realpath} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {javaClasspathArguments,quoteJavaArgument} from '../src/tool-runtime/java-arguments.js';

async function fixture(t:test.TestContext){const root=await mkdtemp(join(tmpdir(),'java-args-'));t.after(()=>rm(root,{recursive:true,force:true}));return root;}
test('Java quoting preserves whitespace, quotes, backslashes, hashes and Unicode',()=>{
 assert.equal(quoteJavaArgument('C:\\space Ω\\tab\t\\"quoted"\n\r\f#end\\'),'"C:\\\\space Ω\\\\tab\\t\\\\\\"quoted\\"\\n\\r\\f#end\\\\"');
 assert.equal(quoteJavaArgument(''),'""');assert.throws(()=>quoteJavaArgument('\0'),/NUL/);
});
test('only long Windows Ghidra java/javac classpaths move into an exclusive owned file',async t=>{
 const root=await fixture(t);
 for(const [i,flag] of ['-cp','-classpath','--class-path'].entries()){
  const run=join(root,String(i));await mkdir(run);
  const cp=(i===1?'C:\\space Ω\\lib\\':'C:\\space #\\lib\\').repeat(2600);
  const original=['-Xmx768m',flag,cp,'Main','literal "quote"','@application-argument'];
  const actual=await javaClasspathArguments(run,'ghidra',i===1?'C:\\jdk\\JAVAC.EXE':'C:\\jdk\\java.exe',original,'win32');
  assert.deepEqual(actual,['-Xmx768m','@'+join(await realpath(run),'java-classpath.args'),'Main','literal "quote"','@application-argument']);
  assert.equal(await readFile(join(run,'java-classpath.args'),'utf8'),'-classpath\n'+quoteJavaArgument(cp)+'\n');
  assert.equal(original[2],cp);
  await assert.rejects(javaClasspathArguments(run,'ghidra',i===1?'C:\\jdk\\javac.exe':'C:\\jdk\\java.exe',original,'win32'),{code:'EEXIST'});
 }
});
test('other tools, platforms, executables, short calls and missing classpaths remain unchanged',async t=>{
 const root=await fixture(t),long=['-cp','x'.repeat(40000),'Main'];
 for(const [tool,exe,args,platform] of [
  ['other','C:\\jdk\\java.exe',long,'win32'],['ghidra','C:\\jdk\\java.exe',long,'linux'],
  ['ghidra','C:\\jdk\\keytool.exe',long,'win32'],['ghidra','C:\\jdk\\java.exe',['-cp','short','Main'],'win32'],
  ['ghidra','C:\\jdk\\java.exe',['x'.repeat(40000),'-cp'],'win32'],
  ['ghidra','C:\\jdk\\java.exe',['x'.repeat(40000)],'win32'],
 ] as const)assert.equal(await javaClasspathArguments(root,tool,exe,args as unknown as string[],platform),args);
 assert.deepEqual(await readdir(root),[]);
});
