import test from 'node:test';
import assert from 'node:assert/strict';
import {ghidraBudget} from '../src/budgets.js';
test('the initial import budget is bounded profile execution policy with a practical default; retired settings are ignored',()=>{
 assert.equal(ghidraBudget({}),3600000);
 assert.equal(ghidraBudget({initialImportSeconds:'86400'}),86400000);
 assert.equal(ghidraBudget({saveSeconds:3600,maxContexts:16}),3600000);
 for(const value of [0,-1,1.5,NaN,Infinity,'1e3',' 60',null,86401])assert.throws(()=>ghidraBudget({initialImportSeconds:value}));
});
