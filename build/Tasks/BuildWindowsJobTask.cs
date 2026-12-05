using Cake.Frosting;
using static NativeBuild;

/// Maintainer-only: the Windows job library loaded by stock Windows PowerShell/.NET; the runtime never compiles.
[TaskName("BuildWindowsJob")]
[TaskDescription("Build runtime/native/windows-job/Insight.WindowsJob.dll (--output, optional --dotnet).")]
public sealed class BuildWindowsJobTask : AsyncFrostingTask<BuildContext>
{
    public override async Task RunAsync(BuildContext context)
    {
        var dotnet = Tool(context, "dotnet", "dotnet");
        var output = RequiredPath(context, "output");
        var original = Path.Combine(NativeRoot(context), "windows-job");
        string[] names = ["OwnedJob.cs", "RegistryRedirect.cs", "DirectoryAlias.cs", "Insight.WindowsJob.csproj", "NuGet.Config", "packages.lock.json"];
        await InTemporaryDirectory("insight-job-build-", async temporary =>
        {
            var source = Path.Combine(temporary, "source");
            CopyInputs(original, source, names);
            var project = Path.Combine(source, "Insight.WindowsJob.csproj");
            await Run(dotnet, ["restore", project, "--locked-mode", "--configfile", Path.Combine(source, "NuGet.Config")], context.RepoRoot);
            await Run(dotnet, ["build", project, "--configuration", "Release", "--no-restore", "-p:PathMap=" + source + "=/_/owned-job"], context.RepoRoot);
            var bytes = File.ReadAllBytes(Path.Combine(source, "bin", "Release", "netstandard2.0", "Insight.WindowsJob.dll"));
            WriteFile(output, bytes);
            Console.WriteLine(ToJson(new
            {
                sdk = await Capture(dotnet, ["--version"], context.RepoRoot),
                target = "netstandard2.0",
                inputs = Inputs(original, names),
                sha256 = Sha256(bytes),
                size = bytes.Length,
            }));
        });
    }
}
