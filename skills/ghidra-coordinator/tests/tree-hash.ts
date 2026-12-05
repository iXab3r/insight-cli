// Test helper: the content of a directory tree, to assert that something was left unchanged.
import {createHash} from 'node:crypto';
import {readFile} from 'node:fs/promises';
import {join} from 'node:path';
import {listFiles} from '../src/hub/repository.js';

export async function hashTree(root:string):Promise<{path:string;size:number;sha256:string}[]>{
  const entries=[];
  for(const path of await listFiles(root)){const bytes=await readFile(join(root,path));entries.push({path,size:bytes.length,sha256:createHash('sha256').update(bytes).digest('hex')});}
  return entries;
}
