// MIT; first-party Windows helper of insight-cli: one native executable, no script host.
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
namespace Insight.Windows {
 public static class Program {
  const string Usage="usage: insight-windows-x64 job <specification.json> | file-version <path> | elevated | birth <pid>... | code-page | ansi-encode";
  public static int Main(string[] args){
   try{
    switch(args.Length==0?"":args[0]){
     case "job" when args.Length==2:OwnedJob.RunSpecification(args[1]);return 0;
     case "file-version" when args.Length==2:Console.Out.Write(FileVersionInfo.GetVersionInfo(args[1]).FileVersion);return 0;
     case "elevated" when args.Length==1:Console.Out.Write(Native.Elevated()?"true":"false");return 0;
     case "birth" when args.Length>=2:for(int i=1;i<args.Length;i++)Console.Out.Write(args[i]+" "+Birth(args[i])+"\n");return 0;
     case "code-page" when args.Length==1:Console.Out.Write(Native.GetACP().ToString());return 0;
     case "ansi-encode" when args.Length==1:return AnsiEncode();
     default:Console.Error.WriteLine(Usage);return 64;
    }
   }catch(Exception error){Console.Error.WriteLine("insight-windows: "+error.Message);return 70;}
  }
  /// UTC creation ticks of a live process, `absent` when no such process runs, `error` when it cannot be read.
  static string Birth(string text){
   if(!uint.TryParse(text,out var pid)||pid==0)return "absent";
   var handle=Native.OpenProcess(Native.QueryLimited,false,pid);
   if(handle==0)return Marshal.GetLastPInvokeError()==87?"absent":"error";
   try{
    if(!Native.GetExitCodeProcess(handle,out var code))return "error";
    if(code!=Native.StillActive)return "absent";
    return Native.CreationTicks(handle).ToString();
   }finally{Native.CloseHandle(handle);}
  }
  /// UTF-8 on stdin to the ANSI code page on stdout; unmappable characters fail rather than being replaced.
  static unsafe int AnsiEncode(){
   string text;using(var input=Console.OpenStandardInput())using(var memory=new MemoryStream()){input.CopyTo(memory);text=new System.Text.UTF8Encoding(false,true).GetString(memory.GetBuffer(),0,(int)memory.Length);}
   if(text.Length==0)return 0;
   // A UTF-8 ANSI code page takes neither best-fit flags nor a default-character report.
   if(Native.GetACP()==65001){var utf8=System.Text.Encoding.UTF8.GetBytes(text);using(var output=Console.OpenStandardOutput())output.Write(utf8,0,utf8.Length);return 0;}
   int defaulted,size;
   fixed(char* chars=text){
    size=Native.WideCharToMultiByte(0,0x400,chars,text.Length,null,0,0,&defaulted);if(size==0)throw new Win32Exception(Marshal.GetLastPInvokeError());
    if(defaulted!=0){Console.Error.WriteLine("insight-windows: text is not representable in the ANSI code page "+Native.GetACP());return 65;}
    var bytes=new byte[size];fixed(byte* target=bytes)if(Native.WideCharToMultiByte(0,0x400,chars,text.Length,target,size,0,null)!=size)throw new Win32Exception(Marshal.GetLastPInvokeError());
    using(var output=Console.OpenStandardOutput())output.Write(bytes,0,bytes.Length);
   }
   return 0;
  }
 }
}
