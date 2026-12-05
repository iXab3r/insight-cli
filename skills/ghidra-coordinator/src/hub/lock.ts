// hub.lock: one hub per data root (docs/HUB.md, Lifecycle). The lock is an SQLite file held in exclusive locking
// mode, so the OS releases it when the process dies. The holder's PID is the database user_version, a big-endian
// integer at byte 60 of the file, readable without taking the lock.
import {DatabaseSync} from 'node:sqlite';
import {mkdir,open} from 'node:fs/promises';
import {dirname} from 'node:path';

export interface HubLock {release():void}

/** Takes the lock or returns undefined when another process holds it. */
export async function acquireHubLock(path:string,pid=process.pid):Promise<HubLock|undefined>{
  await mkdir(dirname(path),{recursive:true});
  const db=new DatabaseSync(path,{timeout:0});
  try{
    db.exec('PRAGMA locking_mode=EXCLUSIVE');
    db.exec('BEGIN EXCLUSIVE');
    db.exec(`PRAGMA user_version=${Math.trunc(pid)}`);
    db.exec('CREATE TABLE IF NOT EXISTS holder(pid INTEGER)');
    db.exec('COMMIT');
  }catch(error){
    try{db.close();}catch{}
    if(/locked|busy/i.test(String((error as Error).message)))return undefined;
    throw error;
  }
  let held=true;
  return {release(){if(held){held=false;db.close();}}};
}

/** PID recorded by the last holder, or undefined when the file is absent or empty. */
export async function lockPid(path:string):Promise<number|undefined>{
  let handle;
  try{handle=await open(path,'r');}catch(error){if((error as NodeJS.ErrnoException).code==='ENOENT')return;throw error;}
  try{const buffer=Buffer.alloc(4);const {bytesRead}=await handle.read(buffer,0,4,60);const pid=bytesRead===4?buffer.readUInt32BE(0):0;return pid||undefined;}
  finally{await handle.close();}
}
