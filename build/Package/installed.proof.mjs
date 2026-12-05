// Copied into the isolated install by the PackageTest task; INSIGHT_PROOF_VERSION is the packed version.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createCliFixture} from './node_modules/@eyeauras/insight-cli/node_modules/@eyeauras/cli-factory/dist/src/testing.js';
import {createInsightCli} from '@eyeauras/insight-cli';
import {readFile} from 'node:fs/promises';
import {packagedMcpJar} from './node_modules/@eyeauras/insight-cli/dist/src/native-inputs.js';

const version=process.env.INSIGHT_PROOF_VERSION;
test('installed skill and commands without source checkout',async t=>{
 assert.ok(packagedMcpJar.includes('node_modules'));
 const f=await createCliFixture(t,{applicationId:'insight-cli'});
 const app=f.createApplication(runtime=>createInsightCli({runtime}));
 const skill=await f.json(app,['skill']);
 assert.ok(skill.path.includes('node_modules'));
 assert.ok((await readFile(skill.path,'utf8')).includes('insight-cli '+version));
 const replies=await f.rpc(app,[['targets','list'],['sessions','list']]);
 assert.equal(replies.length,2);assert.equal(replies[0].result.items.length,0);assert.equal(replies[1].result.items.length,0);
 const extensions=await f.json(app,['ghidra','extensions','list']);assert.equal(extensions.items.length,0);
 const exportHelp=await f.run(app,['ghidra','program','export','--help']);assert.equal(exportHelp.exitCode,0);assert.match(exportHelp.stdout,/GZF/);
 const denied=await f.run(app,['ghidra','open','missing.exe','--session','new','--json']);assert.notEqual(denied.exitCode,0);assert.match(denied.stderr,/permission/i);
 const missing=await f.run(app,['ghidra','functions','get','--session','s_missing','--address','140001000','--json']);assert.notEqual(missing.exitCode,0);assert.match(missing.stderr,/target/);
});
