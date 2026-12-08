import {supportedGhidraVersion} from './runtime-identity.js';
import {release} from 'node:os';
import {fail} from './model.js';
import {catalogArtifact} from './tool-runtime/catalog.js';
import type {ToolArtifact} from './tool-runtime/definition.js';
export interface RuntimeArtifact extends ToolArtifact {}
export const ghidraArchive=catalogArtifact('ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db');
const sequoia='fdaf330d5d9e3a2ad7c58c4cf69c6a145ec8a964c119617d6476f911434d6ca2';
const sonoma:Record<string,string>={arm64:'902d39e245123ed991081801b67edd5b271c3d35573c353c9462d018463780dc',x64:'fdb2693de04dbafd7c2cde11869fb3bee821d558eb704739ece5405d45a46188'};
const jdks:Record<string,[string,string]>={
 'darwin-arm64':['aarch64_mac','6ebcf221c9b41507b14c098e93c6ead6440b8d9bd154f8ec666c4c73abbdb201'],
 'darwin-x64':['x64_mac','34180eb03e6d207c388cce3da668f6cc7cd7508c185c24782fadac2c9c0e66f9'],
 'linux-x64':['x64_linux','4b2220e232a97997b436ca6ab15cbf70171ecff52958a46159dfa5a8c44ca4de'],
 'win32-x64':['x64_windows','d3625e7cadf23787ea540229544b6e2ab494b3b54da1801879e583e1dfee0a64'],
};
export function runtimeCatalog(platform:string=process.platform,arch:string=process.arch,kernel=release()) {
 const jdk=jdks[platform+'-'+arch];if(!jdk)fail('configuration','No verified managed runtime for this OS/architecture; use an external compatible Ghidra installation.');
 const java=catalogArtifact(jdk[1]);
 let ghidra=ghidraArchive,macNatives:RuntimeArtifact|undefined;
 if(platform==='darwin'){
   const major=Number(kernel.split('.')[0]);if(major<23)fail('configuration','Managed macOS runtimes require macOS 14 or newer.');
   if(arch==='arm64'&&major>=24)ghidra=catalogArtifact(sequoia);
   // Homebrew stopped shipping Intel and Sonoma bottles for 12.1.4. Their 12.1.3
   // native tools have identical upstream source trees. Always use 12.1.4 for Java.
   else macNatives=catalogArtifact(sonoma[arch]!);
 }
 return {schema:1,ghidraVersion:supportedGhidraVersion,javaVersion:'21.0.11+10',platform,architecture:arch,ghidra,macNatives,java};
}
