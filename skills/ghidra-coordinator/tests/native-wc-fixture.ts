// Disposable native fixtures for working-copy tests (#161): a no-auth Ghidra Server and a tiny PE.
import {spawn,execFile,type ChildProcess} from 'node:child_process';
import {mkdir,writeFile} from 'node:fs/promises';
import {delimiter,dirname,join} from 'node:path';
import {promisify} from 'node:util';
import {nativeJvmDirectories,type NativeInputs} from '../src/native-inputs.js';
import {javaClasspathArguments} from '../src/tool-runtime/java-arguments.js';

/**
 * Ghidra Server without authentication, as the hub runs it: every valid client name is provisioned and gets
 * write access to every repository. Pinned to Ghidra 12.1.2 internals. Creates repository args[3] at start.
 */
const openServer=`package ghidra.server;
import ghidra.framework.remote.GhidraPrincipal;import ghidra.framework.remote.User;import ghidra.server.remote.GhidraServer;import ghidra.server.security.AuthenticationModule;
import java.lang.reflect.Field;import java.util.*;import javax.security.auth.Subject;import javax.security.auth.callback.Callback;import javax.security.auth.login.LoginException;
public class InsightTestServer {
  static RepositoryManager mgr;
  static Object get(Object o,Class<?> c,String f)throws Exception{Field x=c.getDeclaredField(f);x.setAccessible(true);return x.get(o);}
  static void set(Object o,Class<?> c,String f,Object v)throws Exception{Field x=c.getDeclaredField(f);x.setAccessible(true);x.set(o,v);}
  public static void main(String[] a)throws Exception{
    GhidraServer.main(new String[]{"-i",a[2],"-ip",a[2],"-p"+a[1],a[0]});
    GhidraServer server=(GhidraServer)get(null,GhidraServer.class,"server");
    mgr=(RepositoryManager)get(server,GhidraServer.class,"mgr");
    set(server,GhidraServer.class,"authModule",new Open());
    UserManager users=mgr.getUserManager();if(!users.isValidUser("insight-test"))users.addUser("insight-test");
    try{mgr.createRepository("insight-test",a[3]);}catch(ghidra.util.exception.DuplicateFileException exists){}
    System.out.println("INSIGHT_TEST_SERVER_READY");
  }
  static class Open implements AuthenticationModule {
    public String authenticate(UserManager users,Subject subject,Callback[] callbacks)throws LoginException{
      String name=GhidraPrincipal.getGhidraPrincipal(subject).getName();
      if(!UserManager.isValidUserName(name))throw new LoginException("invalid name "+name);
      try{synchronized(mgr){
        if(!users.isValidUser(name))users.addUser(name);
        @SuppressWarnings("unchecked") Map<String,Repository> repos=(Map<String,Repository>)get(mgr,RepositoryManager.class,"repositoryMap");
        for(Repository r:repos.values()){User u=r.getUser(name);if(u==null||u.isReadOnly())r.setUserPermission(name,User.WRITE);}
      }}catch(Exception e){throw new LoginException(e.toString());}
      return name;
    }
    public Callback[] getAuthenticationCallbacks(){return null;}
    public boolean anonymousCallbacksAllowed(){return false;}
    public boolean isNameCallbackAllowed(){return false;}
  }
}
`;

export async function compileTestServer(inputs:NativeInputs,directory:string):Promise<string>{
  const source=join(directory,'src','ghidra','server','InsightTestServer.java'),classes=join(directory,'classes');
  await mkdir(dirname(source),{recursive:true});await mkdir(classes,{recursive:true});await writeFile(source,openServer);
  const javac=join(dirname(inputs.java),'javac'+(process.platform==='win32'?'.exe':''));
  await promisify(execFile)(javac,await javaClasspathArguments(directory,'ghidra',javac,['-proc:none','-cp',inputs.serverClasspath!,'-d',classes,source]),{windowsHide:true,timeout:120000});
  return classes;
}

export interface TestServer {port:number;child:ChildProcess;stop():Promise<void>}
export async function startTestServer(inputs:NativeInputs,classes:string,data:string,port:number,repository:string,home:string):Promise<TestServer>{
  await mkdir(data,{recursive:true});await mkdir(home,{recursive:true});
  const args=['-Djava.awt.headless=true','-Dghidra.home='+inputs.ghidraHome,...nativeJvmDirectories(home),'-cp',classes+delimiter+inputs.serverClasspath!,
    'ghidra.server.InsightTestServer',data,String(port),'127.0.0.1',repository];
  const child=spawn(inputs.java,await javaClasspathArguments(home,'ghidra',inputs.java,args),{windowsHide:true,stdio:['ignore','pipe','pipe']});
  let log='';child.stdout!.on('data',d=>log+=d);child.stderr!.on('data',d=>log=(log+d).slice(-20000));
  const exited=new Promise<void>(ok=>child.once('close',()=>ok()));
  const stop=async()=>{if(child.exitCode===null&&child.signalCode===null)child.kill('SIGKILL');await exited;};
  for(const deadline=Date.now()+180_000;!log.includes('INSIGHT_TEST_SERVER_READY');await new Promise(r=>setTimeout(r,250)))
    if(Date.now()>deadline||child.exitCode!==null){await stop();throw new Error('Test Ghidra Server did not start: '+log.slice(-2000));}
  return {port,child,stop};
}

/** A 1 KiB PE32 (i386) whose entry calls two small functions at 0x401010 and 0x401020. */
export function tinyPe():Buffer{
  const b=Buffer.alloc(0x400);
  b.write('MZ',0,'latin1');b.writeUInt32LE(0x40,0x3c);b.write('PE\0\0',0x40,'latin1');
  const coff=0x44;b.writeUInt16LE(0x14c,coff);b.writeUInt16LE(1,coff+2);b.writeUInt16LE(0xe0,coff+16);b.writeUInt16LE(0x0102,coff+18);
  const o=coff+20;b.writeUInt16LE(0x10b,o);b.writeUInt32LE(0x200,o+4);b.writeUInt32LE(0x1000,o+16);b.writeUInt32LE(0x1000,o+20);b.writeUInt32LE(0x2000,o+24);
  b.writeUInt32LE(0x400000,o+28);b.writeUInt32LE(0x1000,o+32);b.writeUInt32LE(0x200,o+36);b.writeUInt16LE(4,o+40);b.writeUInt16LE(4,o+48);
  b.writeUInt32LE(0x2000,o+56);b.writeUInt32LE(0x200,o+60);b.writeUInt16LE(3,o+68);
  b.writeUInt32LE(0x100000,o+72);b.writeUInt32LE(0x1000,o+76);b.writeUInt32LE(0x100000,o+80);b.writeUInt32LE(0x1000,o+84);b.writeUInt32LE(16,o+92);
  const s=o+0xe0;b.write('.text',s,'latin1');b.writeUInt32LE(0x200,s+8);b.writeUInt32LE(0x1000,s+12);b.writeUInt32LE(0x200,s+16);b.writeUInt32LE(0x200,s+20);b.writeUInt32LE(0x60000020,s+36);
  Buffer.from([0xe8,0x0b,0,0,0,0xe8,0x16,0,0,0,0xc3]).copy(b,0x200);
  Buffer.from([0x55,0x89,0xe5,0xb8,1,0,0,0,0x5d,0xc3]).copy(b,0x210);
  Buffer.from([0x55,0x89,0xe5,0xb8,2,0,0,0,0x5d,0xc3]).copy(b,0x220);
  return b;
}

/**
 * A 10 KiB PE32+ (AMD64) shaped like a memory dump of a protected program (#213). `.text` holds three functions and
 * a chained fragment, all named by the x64 exception directory (.pdata): f0 (0x140001000) calls f1 and f2; f1 and f2
 * store 0x1234 into globals of .rdata; f2 jumps into its fragment (0x1400010c0). `.vmp0` is executable packer-like
 * junk with no .pdata entries, and the PE entry point is there.
 */
export function dumpPe():Buffer{
  const b=Buffer.alloc(0x2800);
  b.write('MZ',0,'latin1');b.writeUInt32LE(0x40,0x3c);b.write('PE\0\0',0x40,'latin1');
  const coff=0x44;b.writeUInt16LE(0x8664,coff);b.writeUInt16LE(4,coff+2);b.writeUInt16LE(0xf0,coff+16);b.writeUInt16LE(0x0022,coff+18);
  const o=coff+20;b.writeUInt16LE(0x20b,o);b.writeUInt32LE(0x1000,o+4);b.writeUInt32LE(0x4000,o+16);b.writeUInt32LE(0x1000,o+20);
  b.writeBigUInt64LE(0x140000000n,o+24);b.writeUInt32LE(0x1000,o+32);b.writeUInt32LE(0x200,o+36);b.writeUInt16LE(6,o+40);b.writeUInt16LE(6,o+48);
  b.writeUInt32LE(0x5000,o+56);b.writeUInt32LE(0x400,o+60);b.writeUInt16LE(3,o+68);
  b.writeBigUInt64LE(0x100000n,o+72);b.writeBigUInt64LE(0x1000n,o+80);b.writeBigUInt64LE(0x100000n,o+88);b.writeBigUInt64LE(0x1000n,o+96);b.writeUInt32LE(16,o+108);
  b.writeUInt32LE(0x3000,o+112+3*8);b.writeUInt32LE(48,o+112+3*8+4);
  const sections:[string,number,number,number,number,number][]=[
    ['.text',0x1000,0x1000,0x1000,0x400,0x60000020],['.rdata',0x200,0x2000,0x200,0x1400,0x40000040],
    ['.pdata',0x200,0x3000,0x200,0x1600,0x40000040],['.vmp0',0x1000,0x4000,0x1000,0x1800,0xe0000020]];
  sections.forEach(([name,size,rva,raw,file,flags],i)=>{const s=o+0xf0+i*40;b.write(name,s,'latin1');b.writeUInt32LE(size,s+8);b.writeUInt32LE(rva,s+12);
    b.writeUInt32LE(raw,s+16);b.writeUInt32LE(file,s+20);b.writeUInt32LE(flags,s+36);});
  const text=(rva:number,bytes:number[])=>Buffer.from(bytes).copy(b,0x400+rva-0x1000);
  const rel=(from:number,to:number)=>{const v=Buffer.alloc(4);v.writeInt32LE(to-from);return [...v];};
  const store=(at:number,global:number)=>[0xc7,0x05,...rel(at+10,global),0x34,0x12,0,0];
  text(0x1000,[0x48,0x83,0xec,0x28,0xe8,...rel(0x1009,0x1040),0xe8,...rel(0x100e,0x1080),0x48,0x83,0xc4,0x28,0xc3]);
  text(0x1040,[...store(0x1040,0x2100),0xc3]);
  text(0x1080,[0x48,0x83,0xec,0x28,...store(0x1084,0x2104),0xe9,...rel(0x1093,0x10c0)]);
  text(0x10c0,[0x48,0x83,0xc4,0x28,0xc3]);
  // UNWIND_INFO: f0 and f2 allocate 0x28 in a 4-byte prolog, f1 is a leaf, the fragment chains to f2's entry.
  const rdata=(rva:number,bytes:number[])=>Buffer.from(bytes).copy(b,0x1400+rva-0x2000);
  rdata(0x2000,[0x01,0x04,0x01,0x00,0x04,0x42,0x00,0x00]);rdata(0x2008,[0x01,0x00,0x00,0x00]);rdata(0x2010,[0x01,0x04,0x01,0x00,0x04,0x42,0x00,0x00]);
  const chain=Buffer.alloc(16);chain.writeUInt8(0x01|0x04<<3,0);chain.writeUInt32LE(0x1080,4);chain.writeUInt32LE(0x1093,8);chain.writeUInt32LE(0x2010,12);chain.copy(b,0x1400+0x20);
  [[0x1000,0x1013,0x2000],[0x1040,0x104b,0x2008],[0x1080,0x1093,0x2010],[0x10c0,0x10c5,0x2020]].forEach(([begin,end,unwind],i)=>{
    b.writeUInt32LE(begin!,0x1600+i*12);b.writeUInt32LE(end!,0x1600+i*12+4);b.writeUInt32LE(unwind!,0x1600+i*12+8);});
  // Packer-like junk: a deterministic byte stream that decodes into nonsense.
  for(let i=0,x=0x9e3779b9;i<0x1000;i++){x=(Math.imul(x,1103515245)+12345)>>>0;b[0x1800+i]=x>>>24;}
  return b;
}
