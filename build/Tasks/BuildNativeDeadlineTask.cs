using Cake.Frosting;
using static NativeBuild;

/// Maintainer-only (macOS host): the packaged darwin-arm64 deadline launcher. npm build/installation never requires a compiler.
[TaskName("BuildNativeDeadline")]
[TaskDescription("Build runtime/native/deadline-exec-darwin-arm64 with LLVM clang and ld64.lld (--clang, --lld, --output).")]
public sealed class BuildNativeDeadlineTask : AsyncFrostingTask<BuildContext>
{
    public override async Task RunAsync(BuildContext context)
    {
        var clang = RequiredPath(context, "clang");
        var lld = RequiredPath(context, "lld");
        var output = RequiredPath(context, "output");
        var source = Path.Combine(NativeRoot(context), "deadline-exec.c");
        string[] flags = ["--target=arm64-apple-macos13.0", "-Oz", "-g0", "-fno-ident", "-fno-stack-protector", "-Wl,-no_uuid", "-Wl,-platform_version,macos,13.0,13.0"];
        // The ad-hoc linker signature names the output file, so the binary is linked as `deadline-exec`.
        await InTemporaryDirectory("insight-deadline-build-", async temporary =>
        {
            var binary = Path.Combine(temporary, "deadline-exec");
            await Run(clang, [.. flags[..5], "-fuse-ld=" + lld, .. flags[5..], source, "-o", binary], context.RepoRoot);
            var bytes = File.ReadAllBytes(binary);
            WriteFile(output, bytes, executable: true);
            Console.WriteLine(ToJson(new
            {
                platform = "darwin-arm64",
                compiler = FirstLine(await Capture(clang, ["--version"], context.RepoRoot)),
                sourceSha256 = Sha256(source),
                sha256 = Sha256(bytes),
                size = bytes.Length,
                flags,
            }));
        });
    }
}
