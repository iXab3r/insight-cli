// MIT; temporary process-owned DOS object alias. Files remain under profile AppData.
using System;using System.ComponentModel;using System.Runtime.InteropServices;
namespace Insight.Windows {
 internal sealed unsafe partial class DirectoryAlias:IDisposable {
  [StructLayout(LayoutKind.Sequential)] struct Unicode {public ushort Length,MaximumLength;public char* Buffer;}
  [StructLayout(LayoutKind.Sequential)] struct Attributes {public int Length;public nint RootDirectory;public Unicode* ObjectName;public uint Flags;public nint Security,Quality;}
  [LibraryImport("ntdll.dll")] private static partial int NtCreateSymbolicLinkObject(out nint handle,uint access,Attributes* attributes,Unicode* target);
  [LibraryImport("ntdll.dll")] private static partial uint RtlNtStatusToDosError(int status);
  nint handle;public readonly string Path;
  public DirectoryAlias(string directory,string nonce){
   string name=@"\??\insight-cli-"+nonce,target=directory.StartsWith(@"\\?\UNC\",StringComparison.OrdinalIgnoreCase)?@"\??\UNC\"+directory.Substring(8):directory.StartsWith(@"\\?\",StringComparison.Ordinal)?@"\??\"+directory.Substring(4):directory.StartsWith(@"\\",StringComparison.Ordinal)?@"\??\UNC\"+directory.Substring(2):@"\??\"+directory;
   fixed(char* namePointer=name)fixed(char* targetPointer=target){
    var nameValue=new Unicode{Length=checked((ushort)(name.Length*2)),MaximumLength=checked((ushort)(name.Length*2+2)),Buffer=namePointer};
    var targetValue=new Unicode{Length=checked((ushort)(target.Length*2)),MaximumLength=checked((ushort)(target.Length*2+2)),Buffer=targetPointer};
    var attributes=new Attributes{Length=sizeof(Attributes),ObjectName=&nameValue,Flags=0x40};
    // No OBJ_PERMANENT or inherited handle: owner death removes the alias automatically.
    int status=NtCreateSymbolicLinkObject(out handle,0xf0001,&attributes,&targetValue);if(status<0)throw new Win32Exception((int)RtlNtStatusToDosError(status));
   }
   Path=@"\\.\insight-cli-"+nonce+@"\";
  }
  public string File(string name)=>Path+name;
  public void Dispose(){if(handle!=0){Native.CloseHandle(handle);handle=0;}}
 }
}
