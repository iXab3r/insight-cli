import test from 'node:test';
import assert from 'node:assert/strict';
import {CliError} from '@eyeauras/cli-factory';
import {id} from '../src/model.js';
import {scope} from '../src/research.js';

test('a refused selector names its option and shows the value the caller actually sent',()=>{
  // A PowerShell script that reuses $t for a timing overwrites $T, its target: the CLI then receives a TimeSpan.
  const sent='00:00:20.0812345';
  assert.throws(()=>scope({session:'s_4b89bc8a-3bf4-4898-a3ac-5c8a4566af4b',target:sent}),(error:unknown)=>{
    assert.ok(error instanceof CliError);assert.equal(error.code,'coordinator.invalid');
    assert.match(error.message,/^--target must use letters, digits, dot, underscore or hyphen; received "00:00:20\.0812345"\.$/);
    // The value stays in the message only, which Factory redacts; the result names the option.
    assert.deepEqual(error.result,{option:'--target'});return true;});
  assert.throws(()=>scope({session:'s_ 1',target:'t_1'}),/--session must use .*received "s_ 1"\./);
  // An identifier read from stored data keeps the generic wording and adds no result.
  assert.throws(()=>id('bad id'),(error:unknown)=>error instanceof CliError&&/^ID must use .*received "bad id"\.$/.test(error.message)&&error.result===undefined);
  assert.throws(()=>scope({session:'s_1',target:'t_'+'a'.repeat(127)}),(error:unknown)=>error instanceof CliError&&/--target is longer than 128/.test(error.message)&&(error.result as {option:string}).option==='--target');
  assert.deepEqual(scope({session:'s_1',target:'t_1'}),{session:'s_1',target:'t_1'});
});
