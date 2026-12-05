import {fail} from './model.js';
import {number} from './research.js';

/** Validates the content options of a new memory block and returns its size (the content length by default). */
export function blockContent(p:Record<string,unknown>) {
  let length:number|undefined;
  if(p.bytes_hex!==undefined&&p.bytes_base64!==undefined)fail('invalid','Choose bytes-hex or bytes-base64, not both.');
  if(p.bytes_hex!==undefined){const value=String(p.bytes_hex).replace(/\s/g,'');
    if(!value||value.length>33554432||value.length%2||!/^[0-9a-f]+$/i.test(value))fail('invalid','bytes-hex needs complete hex byte pairs, at most 16 MiB.');length=value.length/2;}
  if(p.bytes_base64!==undefined){const value=String(p.bytes_base64);
    if(!value||value.length>22369624||!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value))fail('invalid','bytes-base64 needs canonical padded base64, at most 16 MiB.');
    length=value.length/4*3-(value.endsWith('==')?2:value.endsWith('=')?1:0);}
  const initialized=p.initialized!==false,fill=number(p.fill_byte??0,255),size=number(p.size??length,16777216,1);
  if(length!==undefined&&length>size)fail('invalid','Initial content exceeds the requested block size.');
  if(!initialized&&(length!==undefined||fill!==0))fail('invalid','Uninitialized blocks cannot have byte content or a nonzero fill byte.');
  return {size,initialized};
}
