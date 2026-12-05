using System.Runtime.InteropServices;
using Cake.Frosting;
using static NativeBuild;

/// Maintainer-only (macOS host): the installed CLI uses the packaged helper, never a host compiler.
[TaskName("BuildProcessIdentity")]
[TaskDescription("Build runtime/native/process-identity-darwin-<arch> and its provenance in place (--compiler, default /usr/bin/clang).")]
public sealed class BuildProcessIdentityTask : AsyncFrostingTask<BuildContext>
{
    public override async Task RunAsync(BuildContext context)
    {
        var compiler = Tool(context, "compiler", "/usr/bin/clang");
        var root = NativeRoot(context);
        var architecture = RuntimeInformation.OSArchitecture == Architecture.Arm64 ? "arm64" : "x64";
        var source = Path.Combine(root, "process-identity-darwin.c");
        var binary = Path.Combine(root, "process-identity-darwin-" + architecture);
        string[] flags = ["-arch", architecture == "arm64" ? "arm64" : "x86_64", "-mmacosx-version-min=13.0", "-O2", "-g0", "-Werror", "-Wno-deprecated-declarations"];
        await Run(compiler, [.. flags, source, "-o", binary], context.RepoRoot);
        WriteProvenance(Path.Combine(root, "process-identity.provenance.json"), new
        {
            schema = 1,
            license = "MIT",
            platform = "darwin",
            architecture,
            compiler = await Capture(compiler, ["--version"], context.RepoRoot),
            sourceSha256 = Sha256(source),
            sha256 = Sha256(binary),
            flags,
        });
    }
}
