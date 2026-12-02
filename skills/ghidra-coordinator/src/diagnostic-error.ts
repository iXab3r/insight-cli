import {CliError} from '@eyeauras/cli-factory';

const networkCodes=new Set([
 'ECONNREFUSED','ECONNRESET','ECONNABORTED','EPIPE','ETIMEDOUT','EHOSTUNREACH','ENETUNREACH','ENETDOWN',
 'EADDRNOTAVAIL','EACCES','EPERM','EMFILE','ENFILE','ENOBUFS','ENOTFOUND','EAI_AGAIN',
 'UND_ERR_SOCKET','UND_ERR_CONNECT_TIMEOUT','UND_ERR_HEADERS_TIMEOUT','UND_ERR_BODY_TIMEOUT',
 'UND_ERR_ABORTED','UND_ERR_DESTROYED','UND_ERR_CLOSED','UND_ERR_INVALID_ARG','UND_ERR_HEADERS_OVERFLOW',
 'UND_ERR_REQ_CONTENT_LENGTH_MISMATCH','UND_ERR_RES_CONTENT_LENGTH_MISMATCH','UND_ERR_RESPONSE_EXCEEDED_MAX_SIZE',
 'ERR_STREAM_PREMATURE_CLOSE','ERR_INVALID_ARG_TYPE','ERR_INVALID_CHAR','ERR_INVALID_HTTP_TOKEN','ABORT_ERR',
 'HPE_INVALID_CONSTANT','HPE_INVALID_VERSION','HPE_INVALID_STATUS','HPE_INVALID_HEADER_TOKEN',
 'HPE_INVALID_CONTENT_LENGTH','HPE_UNEXPECTED_CONTENT_LENGTH','HPE_INVALID_CHUNK_SIZE','HPE_INVALID_EOF_STATE',
]);
const names=new Set(['Error','TypeError','RangeError','SyntaxError','AggregateError','AbortError','TimeoutError']);
const errorCodes=new Set([
 'coordinator.credentials','coordinator.idempotency','coordinator.unsupported','audit.unavailable','audit.invalid','storage.aliases','storage.binding','storage.busy','storage.capacity','storage.changed','storage.configuration','storage.data','storage.destination','storage.journal','storage.limit','storage.link','storage.missing','storage.path','storage.pending','storage.repair','storage.retention','storage.type','storage.unavailable','storage.verification','storage.volume',
 'coordinator.transport','coordinator.timeout','coordinator.cancelled','coordinator.remote','coordinator.malformed',
 'coordinator.limit','coordinator.schema','coordinator.binding','coordinator.unknown','coordinator.blocked',
 'coordinator.busy','coordinator.conflict','coordinator.launch','coordinator.capacity','coordinator.invalid',
 'coordinator.migration','coordinator.configuration','coordinator.notFound','permission.denied','usage',
 'tool.timeout','tool.cancelled','tool.output.limit','tool.exit.code','tool.launch','tool.notSent','coordinator.notSent','tool.termination.unverified',
]);
function field(value:unknown,key:string):unknown {
 try{return value&&typeof value==='object'?(value as Record<string,unknown>)[key]:undefined;}catch{return undefined;}
}
function array(value:unknown):value is unknown[]{try{return Array.isArray(value);}catch{return false;}}
export type TransportPhase='fetch'|'body'|'status';
/** Machine categories only: never exception messages, stacks, addresses, headers or response data. */
export function transportDiagnostic(error:unknown,phase:TransportPhase,method:string,port:number,status?:number){
 const codes=new Set<string>(),queue:unknown[]=[error],seen=new Set<unknown>();
 for(let n=0;n<8&&queue.length;n++){
  const value=queue.shift();if(!value||seen.has(value))continue;seen.add(value);
  const code=field(value,'code');if(typeof code==='string'&&networkCodes.has(code)&&codes.size<4)codes.add(code);
  const cause=field(value,'cause');if(cause)queue.push(cause);
  const errors=field(value,'errors'),length=field(errors,'length');if(array(errors)&&typeof length==='number')for(let i=0;i<4&&i<length;i++)queue.push(field(errors,String(i)));
 }
 const name=field(error,'name');
 return {phase,method,port,...(typeof name==='string'&&names.has(name)?{errorName:name}:{}),causeCodes:[...codes],...(status!==undefined?{httpStatus:status}:{})};
}
/** Revalidate even our own error results before persisting any structured diagnostics. */
export function diagnosticFailure(error:unknown):Record<string,unknown>|undefined {
 try{
 if(!(error instanceof CliError)||!errorCodes.has(error.code))return undefined;
 const result:Record<string,unknown>={code:error.code},raw=field(error.result,'transport')??field(field(error.result,'detail'),'transport');
 const phase=field(raw,'phase'),method=field(raw,'method'),port=field(raw,'port');
 if(typeof phase!=='string'||!['fetch','body','status'].includes(phase)||typeof method!=='string'||!['GET','POST'].includes(method)||!Number.isSafeInteger(port)||Number(port)<0||Number(port)>65535)return result;
 const name=field(raw,'errorName'),codes=field(raw,'causeCodes'),status=field(raw,'httpStatus'),safeCodes:string[]=[];
 const length=field(codes,'length');
 if(array(codes)&&typeof length==='number')for(let i=0;i<4&&i<length;i++){const code=field(codes,String(i));if(typeof code==='string'&&networkCodes.has(code))safeCodes.push(code);}
 result.transport={phase,method,port,...(typeof name==='string'&&names.has(name)?{errorName:name}:{}),
  causeCodes:safeCodes,
  ...(Number.isInteger(status)&&Number(status)>=100&&Number(status)<=599?{httpStatus:status}:{})};
 return result;
 }catch{return undefined;}
}
