import {createHash} from 'node:crypto';
import {fail,object} from './model.js';
import {address,number} from './research.js';

export function blockContent(p:Record<string,unknown>) {
  let bytes:Buffer|undefined;
  if(p.bytes_hex!==undefined&&p.bytes_base64!==undefined)fail('invalid','Choose bytes-hex or bytes-base64, not both.');
  if(p.bytes_hex!==undefined){const value=String(p.bytes_hex).replace(/\s/g,'');
    if(!value||value.length>33554432||value.length%2||!/^[0-9a-f]+$/i.test(value))fail('invalid','bytes-hex needs complete hex byte pairs, at most 16 MiB.');bytes=Buffer.from(value,'hex');}
  if(p.bytes_base64!==undefined){const value=String(p.bytes_base64);
    if(!value||value.length>22369624||!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value))fail('invalid','bytes-base64 needs canonical padded base64, at most 16 MiB.');
    bytes=Buffer.from(value,'base64');if(bytes.toString('base64')!==value)fail('invalid','bytes-base64 is not canonical.');}
  const initialized=p.initialized!==false,fill=number(p.fill_byte??0,255),size=number(p.size??bytes?.length,16777216,1);
  if(bytes&&bytes.length>size)fail('invalid','Initial content exceeds the requested block size.');
  if(!initialized&&(bytes||fill!==0))fail('invalid','Uninitialized blocks cannot have byte content or a nonzero fill byte.');
  const content=initialized?Buffer.alloc(size,fill):undefined;if(content&&bytes)bytes.copy(content);
  return {size,initialized,sha256:content?createHash('sha256').update(content).digest('hex'):null};
}
