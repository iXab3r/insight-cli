import {createHash} from 'node:crypto';
/** Public text coordinates are Unicode code points, never native bytes or UTF-16 halves. `hash` adds the text's SHA-256 (saved-file names). */
export function textWindow(source:string,limit:number,offset:number,sourceTruncated=false,hash=true){
 const characters=Array.from(source),selected=characters.slice(offset,offset+limit);
 return {content:selected.join(''),returnedCharacters:selected.length,...(hash?{textSha256:createHash('sha256').update(source).digest('hex')}:{}),totalCharacters:characters.length,limit,offset,sourceTruncated,truncated:sourceTruncated||offset+limit<characters.length,coordinates:'Unicode characters in the returned native text'+(hash?'; hash binds that text,':',')+' which may itself be a truncated prefix'};
}
