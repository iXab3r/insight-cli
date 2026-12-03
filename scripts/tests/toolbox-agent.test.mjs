import test from 'node:test';import assert from 'node:assert/strict';
import {mkdtemp,mkdir,writeFile,readFile,rm} from 'node:fs/promises';import {join} from 'node:path';import {tmpdir} from 'node:os';import {execFile} from 'node:child_process';import {promisify} from 'node:util';import {fileURLToPath} from 'node:url';
const execute=promisify(execFile),runner=fileURLToPath(new URL('../toolbox/run-agent.mjs',import.meta.url));
test('real model evaluator requires separate explicit model-cost opt-in',async()=>{
 await assert.rejects(execute(process.execPath,[runner,'not-read.json'],{env:{...process.env,INSIGHT_NATIVE_DISPOSABLE:'1',INSIGHT_RUN_AGENT_EVAL:''}}),/explicit opt-in/);
});
