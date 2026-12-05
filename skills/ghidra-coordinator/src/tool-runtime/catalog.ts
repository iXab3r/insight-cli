import {readFileSync} from 'node:fs';
import type {ToolArtifact} from './definition.js';
import {fail} from '../model.js';
const catalog=JSON.parse(readFileSync(new URL('../../../runtime/tool-catalog.json',import.meta.url),'utf8')) as Record<string,ToolArtifact>;
/** Expected bytes come from the installed package, never a replaceable remote manifest. */
export function catalogArtifact(sha256:string):ToolArtifact {
 const a=catalog[sha256];
 if(!a)fail('binding','Pinned tool distribution is absent from the packaged catalog.');
 return {...a};
}
