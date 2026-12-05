/** Former span recorder; kept as a plain pass-through for its remaining callers. */
export async function timed<T>(_phase:string,_operation:string,action:()=>Promise<T>):Promise<T>{return action();}
