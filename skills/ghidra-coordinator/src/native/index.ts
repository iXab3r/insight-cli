// Entry points of the native module (#161).
import type {CommandContext} from '@eyeauras/cli-factory';
import {delimiter,join} from 'node:path';
import {analysisDirectory} from '../analysis-storage.js';
import {clientUserName} from '../core/layout.js';
import {nativeExtensionArguments,nativeHelpers,nativeInputs,type NativeInputs} from '../native-inputs.js';
import type {NativeGhidra} from './contract.js';
import {JvmNativeGhidra} from './ghidra.js';
import type {NativeRuntime} from './jvm.js';

export {JvmNativeGhidra} from './ghidra.js';
export type {NativeRuntime} from './jvm.js';

/** The runtime of resolved inputs with helper classes compiled under `directory`. */
export async function nativeRuntime(inputs:NativeInputs,directory:string,temp:string,c?:CommandContext,user=clientUserName()):Promise<NativeRuntime>{
  const classes=await nativeHelpers(directory,inputs,c),v=c?.profile.values??{};
  return {java:inputs.java,ghidraHome:inputs.ghidraHome,classpath:classes+delimiter+inputs.classpath,jvm:nativeExtensionArguments(inputs),user,temp,extensionRoots:inputs.extensionRoots??[],debuggerWheels:inputs.debuggerWheels,
    ...(typeof v.workerHeap==='string'?{heap:v.workerHeap}:{}),...(typeof v.hostHeap==='string'?{hostHeap:v.hostHeap}:{}),
    ...(v.nativeHosts===undefined?{}:{hosts:Number(v.nativeHosts)}),...(v.operationMinutes===undefined?{}:{operationMinutes:Number(v.operationMinutes)})};
}

/** Resolves the profile's Ghidra runtime and returns the native layer bound to it. */
export async function createNativeGhidra(c:CommandContext):Promise<{native:NativeGhidra;runtimeFingerprint:string}>{
  const analysis=analysisDirectory(c),directory=join(analysis,'workspace');
  const inputs=await nativeInputs(c.profile.values,directory,c);
  return {native:new JvmNativeGhidra(await nativeRuntime(inputs,directory,join(analysis,'temp','native'),c)),runtimeFingerprint:inputs.fingerprint};
}
