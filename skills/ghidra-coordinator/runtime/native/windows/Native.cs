// MIT; Win32 calls shared by the helper's subcommands.
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
namespace Insight.Windows {
 internal static unsafe partial class Native {
  public const uint QueryLimited=0x1000,Synchronize=0x100000,StillActive=259,WaitTimeout=258;
  /// DateTime ticks of the FILETIME epoch (1601-01-01 UTC).
  const long FileTimeEpochTicks=504911232000000000;
  [LibraryImport("kernel32.dll",SetLastError=true)] public static partial nint OpenProcess(uint access,[MarshalAs(UnmanagedType.Bool)] bool inherit,uint pid);
  [LibraryImport("kernel32.dll",SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)] public static partial bool GetExitCodeProcess(nint process,out uint code);
  [LibraryImport("kernel32.dll",SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)] private static partial bool GetProcessTimes(nint process,out long creation,out long exit,out long kernel,out long user);
  [LibraryImport("kernel32.dll",SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)] public static partial bool CloseHandle(nint handle);
  [LibraryImport("kernel32.dll",SetLastError=true)] public static partial uint WaitForSingleObject(nint handle,uint timeout);
  [LibraryImport("kernel32.dll")] public static partial nint GetCurrentProcess();
  [LibraryImport("kernel32.dll")] public static partial uint GetACP();
  [LibraryImport("kernel32.dll",SetLastError=true)] public static partial int WideCharToMultiByte(uint codePage,uint flags,char* wide,int wideLength,byte* bytes,int byteLength,nint defaultChar,int* usedDefault);
  [LibraryImport("advapi32.dll",SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)] private static partial bool OpenProcessToken(nint process,uint access,out nint token);
  [LibraryImport("advapi32.dll",SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)] private static partial bool GetTokenInformation(nint token,int type,int* value,int size,out int returned);
  [StructLayout(LayoutKind.Sequential)] struct BasicInformation {public nint ExitStatus,Peb,Affinity,Priority,Pid,ParentPid;}
  [LibraryImport("ntdll.dll")] private static partial int NtQueryInformationProcess(nint process,int type,BasicInformation* value,int size,out int returned);

  public static void Check(bool ok){if(!ok)throw new Win32Exception(Marshal.GetLastPInvokeError());}
  /// Creation time as UTC DateTime ticks, the identity format insight-cli records for Windows processes.
  public static long CreationTicks(nint process){Check(GetProcessTimes(process,out var creation,out _,out _,out _));return creation+FileTimeEpochTicks;}
  public static bool Elevated(){
   Check(OpenProcessToken(GetCurrentProcess(),0x8,out var token));
   try{int elevated;Check(GetTokenInformation(token,20,&elevated,sizeof(int),out _));return elevated!=0;}finally{CloseHandle(token);}
  }
  public static uint ParentPid(){
   BasicInformation value;int status=NtQueryInformationProcess(GetCurrentProcess(),0,&value,sizeof(BasicInformation),out _);
   if(status<0)throw new InvalidOperationException("Parent process is unavailable (0x"+status.ToString("x8")+")");
   return (uint)value.ParentPid;
  }
 }
}
