// Real OS autostart registration round trip with a test-only name. Skipped unless INSIGHT_TEST_AUTOSTART=1, because it
// writes to the user's Task Scheduler / systemd / launchd. It registers but never runs the hub, and removes the entry.
import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {platformAutostart} from '../src/hub/autostart.js';

test('autostart install, status and uninstall go through the OS registration only',
  {skip:process.env.INSIGHT_TEST_AUTOSTART!=='1'?'set INSIGHT_TEST_AUTOSTART=1':false,timeout:120_000},async()=>{
  const autostart=platformAutostart('insight-cli-hub-test-'+randomBytes(4).toString('hex'));
  try{
    assert.equal((await autostart.probe()).installed,false);
    const installed=await autostart.install('logon');
    assert.deepEqual([installed.installed,installed.at],[true,'logon']);
    assert.deepEqual(await autostart.probe(),installed);
    assert.equal((await autostart.uninstall()).installed,false);
    assert.equal((await autostart.probe()).installed,false,'nothing re-creates a removed registration');
  }finally{await autostart.uninstall().catch(()=>{});}
});
