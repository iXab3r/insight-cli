import test from 'node:test';import assert from 'node:assert/strict';import {stracePlan} from '../src/strace.js';
test('owned syscall capture accepts event groups without arbitrary tracer options',()=>{
 const plan=stracePlan({events:'file,io',arg:['space value','quote"value']});assert.deepEqual(plan.programArguments,['space value','quote"value']);assert.ok(plan.arguments.includes('--kill-on-exit'));assert.ok(plan.arguments.includes('trace=%file,read,write,readv,writev'));
 for(const value of [{events:'file,file'},{events:'all'},{events:'file;inject=execve:error=ENOENT'},{stringBytes:0}])assert.throws(()=>stracePlan(value));
 assert.equal(stracePlan({stringBytes:65536,arg:Array(65).fill('x')}).programArguments.length,65);assert.ok(stracePlan({stringBytes:65536}).arguments.includes('65536'));
});
