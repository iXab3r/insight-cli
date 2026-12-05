import test from 'node:test';
import assert from 'node:assert/strict';
import {decodedInstructions} from '../src/decode-results.js';
test('a bounded decode keeps Ghidra\'s instruction rows and rejects a result without its shape',()=>{
 const row={address:'1000',bytes:'c3',length:1,mnemonic:'RET',operands:[],direct_targets:[],computed_flow:false};
 const result={address:'1000',input_bytes:'c3',instructions:[row],consumed_bytes:1,language:'x86:LE:64:default',stop_reason:'terminal_flow'};
 assert.equal(decodedInstructions(result,'1000',1,1),result);
 for(const patch of [{input_bytes:undefined},{instructions:undefined},{stop_reason:undefined}])assert.throws(()=>decodedInstructions({...result,...patch},'1000',1,1));
});
