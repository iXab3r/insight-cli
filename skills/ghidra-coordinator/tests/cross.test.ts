import test from 'node:test';
import assert from 'node:assert/strict';
import {createCliFixture} from '@eyeauras/cli-factory/testing';
import {writeFile} from 'node:fs/promises';
import {join} from 'node:path';
import {createInsightCli} from '../src/cli.js';
import {Research} from '../src/research.js';
import {crossResult,transferResult,transferCategories,logicalPrograms} from '../src/cross-results.js';
// The timeout only detects a deadlock between the paired callers; it allows for a loaded machine running the suite.
test('cross-target output checks actual counts and preserves arbitrary function names while hiding routing',()=>{
  assert.throws(()=>crossResult('/compare_programs_documentation',{}, {programs:[{total_functions:2,documented:2,undocumented:1},{total_functions:0,documented:0,undocumented:0}],count:2}),/inconsistent/);
  const value={dry_run:false,errors:0,...Object.fromEntries(transferCategories.map(key=>[key,{planned:1,applied:1}]))};
  assert.equal(transferResult(value,false).total,17);assert.throws(()=>transferResult({...value,equates:{planned:1,applied:0}},false),/skipped/);
  const scope={session:'s',target:'t'};assert.deepEqual(logicalPrograms({function_a:{name:'program',program:'program'},source_path:'/internal'},new Map([['program',scope]])),{function_a:{name:'program',program:scope}});
});
