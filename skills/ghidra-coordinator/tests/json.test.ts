import test from 'node:test';
import assert from 'node:assert/strict';
import {parseDomainJson} from '../src/json.js';
test('64-bit domain integers survive JSON without rounding or changing safe numbers/text',()=>{
  const source='{"wide":9223372036854775807,"negative":-9223372036854775808,"safe":19,"ratio":0.5,"text":"9223372036854775807"}';
  const expected={wide:'9223372036854775807',negative:'-9223372036854775808',safe:19,ratio:0.5,text:'9223372036854775807'};
  assert.deepEqual(parseDomainJson(source),expected);
});
