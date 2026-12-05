// MIT; inject only the packaged registry shim into the child handle returned by our own CreateProcess.
using System;using System.ComponentModel;using System.IO;using System.Runtime.InteropServices;using System.Text;
namespace Insight.Windows {
 internal sealed unsafe partial class RegistryRedirect:IDisposable {
  [StructLayout(LayoutKind.Sequential)] struct Security {public int Size;public nint Descriptor;public int Inherit;}
  [LibraryImport("advapi32.dll",StringMarshalling=StringMarshalling.Utf16)] private static partial int RegLoadAppKeyW(string file,out nint key,uint rights,uint options,uint reserved);
  [LibraryImport("advapi32.dll",StringMarshalling=StringMarshalling.Utf16)] private static partial int RegCreateKeyExW(nint root,string name,int reserved,string type,int options,uint rights,Security* security,out nint key,out int disposition);
  [LibraryImport("advapi32.dll")] private static partial int RegCloseKey(nint key);
  [LibraryImport("kernel32.dll",SetLastError=true,StringMarshalling=StringMarshalling.Utf16)] private static partial nint LoadLibraryW(string file);
  [LibraryImport("kernel32.dll",SetLastError=true,StringMarshalling=StringMarshalling.Utf8)] private static partial nint GetProcAddress(nint module,string name);
  [LibraryImport("kernel32.dll",SetLastError=true,StringMarshalling=StringMarshalling.Utf16)] private static partial uint GetFileAttributesW(string file);
  [LibraryImport("kernel32.dll")] [return:MarshalAs(UnmanagedType.Bool)] private static partial bool FreeLibrary(nint module);
  nint hive,user,module;FileStream held;delegate* unmanaged<nint,byte*,int> prepare;readonly string shim,ack,nonce;DirectoryAlias alias;
  static void Check(int code){if(code!=0)throw new Win32Exception(code);}
  public RegistryRedirect(string root,string source,string nonce){
   this.nonce=nonce;shim=Path.Combine(root,"insight-registry-"+nonce+".dll");ack=Path.Combine(root,"registry-isolated.bin");
   try{
    File.Copy(source,shim,false);held=new FileStream(shim,FileMode.Open,FileAccess.Read,FileShare.Read);
    module=LoadLibraryW(shim);if(module==0)throw new Win32Exception(Marshal.GetLastPInvokeError());var entry=GetProcAddress(module,"InsightPrepareProcess");if(entry==0)throw new InvalidOperationException("Owned registry loader entry is unavailable");prepare=(delegate* unmanaged<nint,byte*,int>)entry;
    Check(RegLoadAppKeyW(Path.Combine(root,"user-settings.hive"),out hive,0xf003f,0,0));
    var security=new Security{Size=sizeof(Security),Inherit=1};Check(RegCreateKeyExW(hive,"user",0,null,0,0xf003f,&security,out user,out _));
    alias=new DirectoryAlias(root,nonce);if(GetFileAttributesW(alias.File(Path.GetFileName(shim)))==0xffffffff)throw new Win32Exception(Marshal.GetLastPInvokeError(),"Owned registry DLL alias is unavailable");
    Environment.SetEnvironmentVariable("INSIGHT_PRIVATE_HKCU_HANDLE",user.ToString("X"));Environment.SetEnvironmentVariable("INSIGHT_PRIVATE_HKCU_ACK",ack);Environment.SetEnvironmentVariable("INSIGHT_PRIVATE_HKCU_NONCE",nonce);
   }catch{Dispose();throw;}
  }
  public void Prepare(nint process,uint pid){
   var name=Encoding.ASCII.GetBytes(alias.File(Path.GetFileName(shim))+"\0");int ok;
   fixed(byte* text=name)ok=prepare(process,text);
   if(ok==0)throw new Win32Exception(Marshal.GetLastSystemError());
  }
  public void Verify(nint process,uint pid){
   for(int i=0;i<100;i++){
    byte[] proof=null;try{proof=File.ReadAllBytes(ack);}catch(IOException){}
    if(proof!=null&&proof.Length==48){if(BitConverter.ToUInt32(proof,0)!=0x49484b31||BitConverter.ToUInt32(proof,4)!=pid||Encoding.ASCII.GetString(proof,12,36)!=nonce)throw new InvalidOperationException("Owned registry initialization receipt is invalid");Check((int)BitConverter.ToUInt32(proof,8));return;}
    if(Native.GetExitCodeProcess(process,out var code)&&code!=Native.StillActive)throw new InvalidOperationException("Owned tool exited before registry initialization (0x"+code.ToString("x8")+")");
    System.Threading.Thread.Sleep(50);
   }
   throw new InvalidOperationException("Owned registry initialization receipt is missing after its deadline");
  }
  public void Dispose(){Environment.SetEnvironmentVariable("INSIGHT_PRIVATE_HKCU_HANDLE",null);Environment.SetEnvironmentVariable("INSIGHT_PRIVATE_HKCU_ACK",null);Environment.SetEnvironmentVariable("INSIGHT_PRIVATE_HKCU_NONCE",null);if(user!=0){RegCloseKey(user);user=0;}if(hive!=0){RegCloseKey(hive);hive=0;}if(module!=0){FreeLibrary(module);module=0;}if(alias!=null){alias.Dispose();alias=null;}if(held!=null){held.Dispose();held=null;}}
 }
}
