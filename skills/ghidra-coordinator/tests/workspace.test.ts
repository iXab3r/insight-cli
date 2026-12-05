import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, readFile, writeFile, rm, chmod, unlink } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import {DatabaseSync} from 'node:sqlite';
import { Workspace } from '../src/workspace.js';

async function fixture(t: {after: (action: () => Promise<void>) => void}) {
  const root = await mkdtemp(join(tmpdir(), 'insight-workspace-'));
  const directory = join(root, 'profile');
  const store = new Workspace(directory, 'default');
  const stores = [store];
  function openWorkspace(path = directory, profile = 'default') {
    const selected = new Workspace(path, profile); stores.push(selected); return selected;
  }
  t.after(async () => { for (const selected of stores) selected.close(); await rm(root, {recursive: true, force: true}); });
  async function file(name: string, contents: string) {
    const path = join(root, name); await mkdir(join(path, '..'), {recursive: true});
    await writeFile(path, contents); return path;
  }
  return {root, directory, store, file, openWorkspace};
}

test('consumed bytes determine identity, immutable copies survive source edits, same basename is no selector', async t => {
  const {store, file} = await fixture(t);
  const a = await file('a/client.exe', 'first executable');
  const b = await file('b/client.exe', 'second executable');
  const duplicate = await file('c/different.exe', 'first executable');
  const [target, other, again] = await Promise.all([store.importTarget(a), store.importTarget(b), store.importTarget(duplicate)]);
  assert.equal(target.id, again.id); assert.notEqual(target.id, other.id);
  assert.equal(target.name, again.name); assert.ok(['client.exe', 'different.exe'].includes(target.name));
  assert.equal(other.name, 'client.exe');
  await writeFile(a, 'modified executable');
  assert.equal(await readFile(await store.artifacts.verify(target.input), 'utf8'), 'first executable');
  assert.notEqual((await store.importTarget(a)).id, target.id);
  assert.equal(store.targets().length, 3);
  await assert.rejects(store.importTarget(await file('empty.exe', '')), /nonempty regular file/);
});

test('schema version and profile identity refuse a newer or foreign workspace', async t => {
  const {store, directory, root, file, openWorkspace} = await fixture(t);
  const target = await store.importTarget(await file('fixture.exe', 'fixture'));
  const other = openWorkspace(join(root, 'other'), 'other');
  const foreign = await other.importTarget(await file('copy.exe', 'fixture'));
  assert.notEqual(target.id, foreign.id);
  assert.throws(() => other.target(target.id), /selected profile/);
  assert.throws(() => new Workspace(directory, 'other'), /different profile/);
  const sql = new DatabaseSync(join(directory, 'workspace.sqlite'));
  try { sql.exec('PRAGMA user_version=6;'); assert.throws(() => new Workspace(directory, 'default'), /newer than this build/); }
  finally { sql.close(); }
});

test('administration requests replay by caller identity and keep completed outcomes immutable', async t => {
  const {store} = await fixture(t);
  const first = store.reserveAdministration('capture.run', {value: 1}, 'caller-1');
  assert.equal(first.replay, false);
  assert.deepEqual(store.reserveAdministration('capture.run', {value: 1}, 'caller-1'), {request: first.request, replay: true});
  assert.throws(() => store.reserveAdministration('capture.run', {value: 2}, 'caller-1'), /different effective input/);
  assert.equal(store.administrationByCaller('caller-1')?.id, first.request.id);
  store.administrationState(first.request.id, 'running');
  assert.throws(() => store.administrationState(first.request.id, 'running'), /already started/);
  const applied = store.administrationState(first.request.id, 'applied', {state: 'done'});
  assert.deepEqual(store.administrationState(first.request.id, 'applied', {state: 'done'}), applied);
  assert.throws(() => store.administrationState(first.request.id, 'failed', {}), /immutable/);
});

test('a missing saved artifact fails clearly without changing the target identity', async t => {
  const {store, file} = await fixture(t);
  const target = await store.importTarget(await file('fixture.exe', 'fixture'));
  const saved = store.artifacts.path(target.input);
  assert.equal(await store.artifacts.verify(target.input), saved);
  await chmod(saved, 0o600); await unlink(saved);
  await assert.rejects(store.artifacts.verify(target.input), /missing/);
  assert.equal(store.target(target.id).binarySha256, target.binarySha256);
});
