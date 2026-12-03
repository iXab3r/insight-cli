import test from 'node:test';
import assert from 'node:assert/strict';
import {reviewState} from '../src/work/model.js';

const source={sha256:'a'.repeat(64)};
const approved={approved:true,sourceSha256:source.sha256};

test('reviewState reports an approval of the current package under its definition revision',()=>{
  assert.equal(reviewState({source,review:approved,definitionRevision:1,packageDefinitionRevision:1}),'approved');
  assert.equal(reviewState({source,review:{...approved,approved:false},definitionRevision:1,packageDefinitionRevision:1}),'rejected');
  assert.equal(reviewState({source}),'none');
});

test('reviewState is stale after the source changes or the definition is revised past the package',()=>{
  assert.equal(reviewState({source:{sha256:'b'.repeat(64)},review:approved}),'stale');
  assert.equal(reviewState({source,review:approved,definitionRevision:2,packageDefinitionRevision:1}),'stale');
});

test('an explicitly reopened approval or a review bound to another passport is stale',()=>{
  assert.equal(reviewState({source,review:approved,invalidated:{reason:'dependency changed'}}),'stale');
  assert.equal(reviewState({source,review:approved,reviewRequired:{reason:'new evidence'}}),'stale');
  assert.equal(reviewState({source,contract:{sha256:'b'.repeat(64)},review:{...approved,contractSha256:'c'.repeat(64)}}),'stale');
});
