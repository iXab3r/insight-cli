import test from 'node:test';
import assert from 'node:assert/strict';
import {writeFile,readFile,mkdir,stat} from 'node:fs/promises';
import {join} from 'node:path';
import {createCliFixture} from '@eyeauras/cli-factory/testing';
import {createInsightCli} from '../src/cli.js';
import {ilspyComponents} from '../src/ilspy.js';
test('ILSpy catalog supports only explicitly mirrored runtimes',()=>{
 for(const [platform,arch]of [['darwin','arm64'],['darwin','x64'],['linux','x64'],['win32','x64']] as const){const c=ilspyComponents(platform,arch);assert.equal(Object.keys(c).length,2);assert.match(c.dotnet!.url,/insight-cli\/releases\/download\/tool-dotnet-/);}
 assert.throws(()=>ilspyComponents('linux','arm64'),/No pinned/);
});
