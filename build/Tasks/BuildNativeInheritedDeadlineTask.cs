using Cake.Frosting;
using static NativeBuild;

/// Maintainer-only (macOS host, Apple ARM64e ABI): the inherited-deadline dylib. npm install/build never invokes a compiler.
[TaskName("BuildNativeInheritedDeadline")]
[TaskDescription("Build runtime/native/deadline-alarm-darwin-universal.dylib with Apple /usr/bin/clang (--output).")]
public sealed class BuildNativeInheritedDeadlineTask : AsyncFrostingTask<BuildContext>
{
    public override async Task RunAsync(BuildContext context)
    {
        var output = RequiredPath(context, "output");
        var source = Path.Combine(NativeRoot(context), "deadline-alarm.c");
        string[] flags = ["-arch", "arm64", "-arch", "arm64e", "-mmacosx-version-min=13.0", "-dynamiclib", "-Oz", "-g0", "-fno-ident", "-fno-stack-protector", "-Wl,-install_name,@rpath/insight-deadline-alarm.dylib"];
        // The ad-hoc linker signature names the output file, so the library is linked as `deadline-alarm.dylib`.
        await InTemporaryDirectory("insight-inherited-build-", async temporary =>
        {
            var binary = Path.Combine(temporary, "deadline-alarm.dylib");
            await Run("/usr/bin/clang", [.. flags, source, "-o", binary], context.RepoRoot);
            var bytes = File.ReadAllBytes(binary);
            WriteFile(output, bytes, executable: true);
            Console.WriteLine(ToJson(new
            {
                platform = "darwin-arm64-and-arm64e",
                compiler = FirstLine(await Capture("/usr/bin/clang", ["--version"], context.RepoRoot)),
                sdk = await Capture("/usr/bin/xcrun", ["--show-sdk-version"], context.RepoRoot),
                sourceSha256 = Sha256(source),
                sha256 = Sha256(bytes),
                size = bytes.Length,
                flags,
            }));
        });
    }
}
