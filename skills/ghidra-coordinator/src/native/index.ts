// Entry points of the native module (#161). Stub until agent B implements it; signatures are part of the contract.
import type {CommandContext} from '@eyeauras/cli-factory';
import type {NativeGhidra} from './contract.js';
/** Resolves the profile's Ghidra runtime and returns the native layer bound to it. */
export async function createNativeGhidra(_c:CommandContext):Promise<{native:NativeGhidra;runtimeFingerprint:string}>{throw new Error('native: not implemented');}
