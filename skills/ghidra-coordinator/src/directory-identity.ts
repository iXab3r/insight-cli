import {realpathSync,statSync} from 'node:fs';

/** Windows packaged apps can expose one directory through distinct real paths. */
export function sameDirectory(left:string,right:string):boolean {
  const a=realpathSync.native(left),b=realpathSync.native(right);
  if(a===b)return true;
  const x=statSync(a,{bigint:true}),y=statSync(b,{bigint:true});
  return x.isDirectory()&&y.isDirectory()&&x.ino!==0n&&x.dev===y.dev&&x.ino===y.ino;
}
