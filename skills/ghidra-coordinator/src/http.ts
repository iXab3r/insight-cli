// HTTP for the hub, the Work ledger and the Ghidra worker (#191). node:http sets no time limit on a request or its
// response, unlike the built-in fetch (undici), which drops a response that has not started within 300 seconds. A
// Ghidra operation or a hub transfer takes as long as it takes; a refused or broken connection still fails at once.
import {request as plainRequest,type IncomingMessage} from 'node:http';
import {request as tlsRequest} from 'node:https';
import {Readable} from 'node:stream';

export interface HttpReply {
  status:number;
  ok:boolean;
  header(name:string):string|undefined;
  /** The body as text; it can be read once. */
  text():Promise<string>;
  json<T=unknown>():Promise<T>;
  /** The body as a stream, for downloads. */
  body:IncomingMessage;
}

export function send(url:string|URL,o:{method:string;headers?:Record<string,string>;body?:string|Buffer|Readable}):Promise<HttpReply>{
  const target=typeof url==='string'?new URL(url):url,request=target.protocol==='https:'?tlsRequest:plainRequest;
  return new Promise((resolve,reject)=>{
    const outgoing=request(target,{method:o.method,headers:o.headers},response=>{
      const status=response.statusCode??0;
      const text=async()=>{const chunks:Buffer[]=[];for await(const chunk of response)chunks.push(chunk as Buffer);return Buffer.concat(chunks).toString('utf8');};
      resolve({status,ok:status>=200&&status<300,body:response,text,json:async()=>JSON.parse(await text()),
        header:name=>{const value=response.headers[name.toLowerCase()];return Array.isArray(value)?value.join(', '):value;}});
    });
    outgoing.on('error',reject);
    if(o.body instanceof Readable){o.body.on('error',error=>outgoing.destroy(error));o.body.pipe(outgoing);}
    else outgoing.end(o.body);
  });
}
