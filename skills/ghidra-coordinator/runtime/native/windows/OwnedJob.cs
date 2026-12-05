// MIT; first-party Windows Job Object executor. It never attaches another process to the job.
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Threading;
namespace Insight.Windows {
 internal static unsafe partial class OwnedJob {
  sealed class Specification {public string nonce,executable,cwd,nativeMutex,registryShim;public string[] arguments;public int timeoutMs;public uint observedPid;public long observedBirthTicks;}
  sealed class Started {public uint ChildPid;public long ChildBirthTicks;}
  static Specification Read(string path){
   using var document=JsonDocument.Parse(File.ReadAllBytes(path));var root=document.RootElement;
   string Text(string name)=>root.TryGetProperty(name,out var value)&&value.ValueKind==JsonValueKind.String?value.GetString():null;
   if(!root.TryGetProperty("schema",out var schema)||schema.GetInt32()!=2||!Guid.TryParse(Text("nonce"),out _)||!root.TryGetProperty("arguments",out var list)||list.GetArrayLength()>256)throw new ArgumentException("Invalid owned job specification");
   var arguments=new string[list.GetArrayLength()];int index=0;foreach(var item in list.EnumerateArray())arguments[index++]=item.GetString();
   return new Specification{nonce=Text("nonce"),executable=Text("executable"),cwd=Text("cwd"),nativeMutex=Text("nativeMutex"),registryShim=Text("registryShim"),arguments=arguments,timeoutMs=root.GetProperty("timeoutMs").GetInt32(),
    observedPid=root.TryGetProperty("observedPid",out var observed)?observed.GetUInt32():0,observedBirthTicks=root.TryGetProperty("observedBirthTicks",out var birth)?long.Parse(birth.GetString()):0};
  }
  static void Save(string path,string nonce,string phase,uint childPid,long childBirth,uint? exitCode){
   using var file=new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.Read);
   using(var json=new Utf8JsonWriter(file)){
    json.WriteStartObject();json.WriteNumber("schema",1);json.WriteString("nonce",nonce);json.WriteString("phase",phase);json.WriteNumber("launcherPid",Environment.ProcessId);json.WriteNumber("childPid",childPid);json.WriteString("childBirthTicks",childBirth.ToString());
    if(exitCode is uint code)json.WriteNumber("childExitCode",code);json.WriteEndObject();
   }
   file.Flush(true);
  }
  public static void RunSpecification(string path){
   path=Path.GetFullPath(path);var root=Path.GetDirectoryName(path);var spec=Read(path);
   Environment.SetEnvironmentVariable("TEMP",root);Environment.SetEnvironmentVariable("TMP",root);
   nint observed=0;Mutex mutex=null;RegistryRedirect registry=null;bool held=false;
   try{
    if(spec.observedPid!=0){observed=Native.OpenProcess(Native.Synchronize|Native.QueryLimited,false,spec.observedPid);if(observed==0||Native.CreationTicks(observed)!=spec.observedBirthTicks||Native.WaitForSingleObject(observed,0)!=Native.WaitTimeout)throw new InvalidOperationException("Observed process identity changed or exited");}
    if(spec.nativeMutex!=null){if(spec.nativeMutex!=@"Local\insight-cli-procmon-capture")throw new ArgumentException("Invalid native capture mutex");mutex=new Mutex(false,spec.nativeMutex);try{held=mutex.WaitOne(0);}catch(AbandonedMutexException){held=true;}if(!held)throw new InvalidOperationException("Another owned Process Monitor capture is active");foreach(var name in new[]{"Procmon","Procmon64","Procmon64a"}){var foreign=Process.GetProcessesByName(name);try{if(foreign.Length!=0)throw new InvalidOperationException("An existing Process Monitor instance is not owned by this capture");}finally{foreach(var process in foreign)process.Dispose();}}}
    if(spec.registryShim!=null){if(!string.Equals(Path.GetFileName(spec.executable),"Procmon64.exe",StringComparison.OrdinalIgnoreCase))throw new ArgumentException("Registry isolation is admitted only for the owned ProcMon child");if(!string.Equals(Path.GetFullPath(spec.cwd),root,StringComparison.OrdinalIgnoreCase))throw new ArgumentException("Owned registry loading requires its private run directory");registry=new RegistryRedirect(root,spec.registryShim,spec.nonce);}
    Started started=null;
    var (kind,code)=Run(spec.executable,spec.arguments,spec.cwd,spec.timeoutMs,origin=>{started=origin;Save(Path.Combine(root,"job-started.json"),spec.nonce,"assigned_suspended",origin.ChildPid,origin.ChildBirthTicks,null);},registry==null?null:registry.Prepare,registry==null?null:registry.Verify);
    Save(Path.Combine(root,"job-result.json"),spec.nonce,kind,started.ChildPid,started.ChildBirthTicks,code);
   }finally{registry?.Dispose();if(held)mutex.ReleaseMutex();mutex?.Dispose();if(observed!=0)Native.CloseHandle(observed);}
  }

  [StructLayout(LayoutKind.Sequential)] struct Limits {public long ProcessTime,JobTime;public uint Flags;public nuint MinWorkingSet,MaxWorkingSet;public uint ActiveProcesses;public nuint Affinity;public uint Priority,Scheduling;}
  [StructLayout(LayoutKind.Sequential)] struct IO {public ulong ReadOps,WriteOps,OtherOps,ReadBytes,WriteBytes,OtherBytes;}
  [StructLayout(LayoutKind.Sequential)] struct Extended {public Limits Basic;public IO Io;public nuint ProcessMemory,JobMemory,PeakProcessMemory,PeakJobMemory;}
  [StructLayout(LayoutKind.Sequential)] struct Startup {public uint Size;public nint Reserved,Desktop,Title;public uint X,Y,XSize,YSize,XChars,YChars,Fill,Flags;public ushort Show,ReservedSize;public nint ReservedBytes,Input,Output,Error;}
  [StructLayout(LayoutKind.Sequential)] struct PI {public nint Process,Thread;public uint Pid,Tid;}
  [LibraryImport("kernel32.dll",SetLastError=true)] private static partial nint CreateJobObjectW(nint attributes,nint name);
  [LibraryImport("kernel32.dll",SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)] private static partial bool SetInformationJobObject(nint job,int type,Extended* value,uint size);
  [LibraryImport("kernel32.dll",SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)] private static partial bool AssignProcessToJobObject(nint job,nint process);
  [LibraryImport("kernel32.dll",SetLastError=true,StringMarshalling=StringMarshalling.Utf16)] [return:MarshalAs(UnmanagedType.Bool)] private static partial bool CreateProcessW(string app,char* command,nint processAttributes,nint threadAttributes,[MarshalAs(UnmanagedType.Bool)] bool inherit,uint flags,nint environment,string directory,Startup* startup,PI* process);
  [LibraryImport("kernel32.dll",SetLastError=true)] private static partial uint ResumeThread(nint thread);
  [LibraryImport("kernel32.dll",SetLastError=true)] private static partial uint WaitForMultipleObjects(uint count,nint* handles,[MarshalAs(UnmanagedType.Bool)] bool all,uint timeout);
  [LibraryImport("kernel32.dll",SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)] private static partial bool TerminateJobObject(nint job,uint code);
  [LibraryImport("kernel32.dll",SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)] private static partial bool TerminateProcess(nint process,uint code);
  [LibraryImport("kernel32.dll")] private static partial nint GetStdHandle(int id);
  static string Quote(string text){var b=new StringBuilder("\"");int slashes=0;foreach(char c in text){if(c=='\\'){slashes++;continue;}if(c=='\"'){b.Append('\\',slashes*2+1);b.Append(c);}else{b.Append('\\',slashes);b.Append(c);}slashes=0;}b.Append('\\',slashes*2);return b.Append('"').ToString();}
  /// The owner is this helper's parent, the insight-cli process; a parent born after us is a reused PID.
  static nint Owner(){
   var owner=Native.OpenProcess(Native.Synchronize|Native.QueryLimited,false,Native.ParentPid());if(owner==0)throw new InvalidOperationException("Owner already exited");
   if(Native.CreationTicks(owner)>Native.CreationTicks(Native.GetCurrentProcess())||Native.WaitForSingleObject(owner,0)!=Native.WaitTimeout){Native.CloseHandle(owner);throw new InvalidOperationException("Owner already exited");}
   return owner;
  }
  static (string,uint) Run(string executable,string[] arguments,string directory,int timeoutMs,Action<Started> started,Action<nint,uint> prepare,Action<nint,uint> initialized){
   if(timeoutMs<1000||timeoutMs>600000||!Path.IsPathRooted(executable))throw new ArgumentException("Invalid owned job specification");
   var owner=Owner();var job=CreateJobObjectW(0,0);var child=new PI();bool assigned=false;
   try{
    if(job==0)throw new Win32Exception(Marshal.GetLastPInvokeError());
    var limits=new Extended();limits.Basic.Flags=0x2000;Native.Check(SetInformationJobObject(job,9,&limits,(uint)sizeof(Extended)));
    var startup=new Startup{Size=(uint)sizeof(Startup),Flags=0x100,Input=GetStdHandle(-10),Output=GetStdHandle(-11),Error=GetStdHandle(-12)};
    var command=new StringBuilder(Quote(executable));foreach(var argument in arguments)command.Append(' ').Append(Quote(argument));if(command.Length>=32767)throw new ArgumentException("Windows command line exceeds its bound");
    var line=(command.ToString()+"\0").ToCharArray();
    fixed(char* text=line)Native.Check(CreateProcessW(executable,text,0,0,true,0x08000004,0,directory,&startup,&child));
    Native.Check(AssignProcessToJobObject(job,child.Process));assigned=true;
    var origin=new Started{ChildPid=child.Pid,ChildBirthTicks=Native.CreationTicks(child.Process)};started(origin);prepare?.Invoke(child.Process,child.Pid);
    if(Native.WaitForSingleObject(owner,0)!=Native.WaitTimeout){Native.Check(TerminateJobObject(job,130));return ("owner_lost",130);}
    if(ResumeThread(child.Thread)==0xffffffff)throw new Win32Exception(Marshal.GetLastPInvokeError());initialized?.Invoke(child.Process,child.Pid);
    var handles=stackalloc nint[2]{child.Process,owner};var outcome=WaitForMultipleObjects(2,handles,false,(uint)timeoutMs);
    if(outcome==0){Native.Check(Native.GetExitCodeProcess(child.Process,out var code));return ("completed",code);}
    if(outcome==1||outcome==Native.WaitTimeout){uint code=outcome==1?130u:124u;Native.Check(TerminateJobObject(job,code));Native.WaitForSingleObject(child.Process,5000);return (outcome==1?"owner_lost":"timeout",code);}
    throw new Win32Exception(Marshal.GetLastPInvokeError());
   }finally{if(child.Process!=0&&!assigned)TerminateProcess(child.Process,125);if(job!=0)Native.CloseHandle(job);if(child.Thread!=0)Native.CloseHandle(child.Thread);if(child.Process!=0)Native.CloseHandle(child.Process);Native.CloseHandle(owner);}
  }
 }
}
