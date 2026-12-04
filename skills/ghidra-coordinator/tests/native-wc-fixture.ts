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
