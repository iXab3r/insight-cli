import test from 'node:test';
import assert from 'node:assert/strict';
import {ghidraBudget} from '../src/budgets.js';
test('native budgets are bounded profile execution policy with practical defaults',()=>{
 assert.equal(ghidraBudget({},'import'),3600000);assert.equal(ghidraBudget({},'save'),120000);
 assert.equal(ghidraBudget({initialImportSeconds:'86400'},'import'),86400000);
 assert.equal(ghidraBudget({saveSeconds:3600},'save'),3600000);
 for(const value of [0,-1,1.5,NaN,Infinity,'1e3',' 60',null,86401])assert.throws(()=>ghidraBudget({initialImportSeconds:value},'import'));
 for(const value of [0,3601,'abc'])assert.throws(()=>ghidraBudget({saveSeconds:value},'save'));
});
