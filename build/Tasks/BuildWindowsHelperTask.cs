using Cake.Frosting;
using static NativeBuild;

/// Maintainer-only (Windows host with the .NET SDK and Visual Studio C++ x64 tools): publishes the Native AOT Windows
/// helper. Consumers run the committed executable; nothing is compiled or interpreted at runtime.
[TaskName("BuildWindowsHelper")]
[TaskDescription("Publish runtime/native/windows/insight-windows-x64.exe with Native AOT and record provenance.json (optional --output, --dotnet, --update-lock).")]
public sealed class BuildWindowsHelperTask : AsyncFrostingTask<BuildContext>
{
    private const string Executable = "insight-windows-x64.exe";

    public override async Task RunAsync(BuildContext context)
    {
        var dotnet = Tool(context, "dotnet", "dotnet");
        var original = Path.Combine(NativeRoot(context), "windows");
        var output = OptionalPath(context, "output") ?? Path.Combine(original, Executable);
        var updateLock = context.Arguments.HasArgument("update-lock");
        string[] sources = ["Program.cs", "Native.cs", "OwnedJob.cs", "RegistryRedirect.cs", "DirectoryAlias.cs", "Insight.Windows.csproj", "NuGet.Config"];
        string[] names = updateLock ? sources : [.. sources, "packages.lock.json"];
        await InTemporaryDirectory("insight-windows-build-", async temporary =>
        {
            var source = Path.Combine(temporary, "source");
            CopyInputs(original, source, names);
            // The repository's SDK pin applies outside the repository too.
            File.Copy(Path.Combine(context.RepoRoot, "global.json"), Path.Combine(source, "global.json"));
            var project = Path.Combine(source, "Insight.Windows.csproj");
            await Run(dotnet, ["restore", project, updateLock ? "--force-evaluate" : "--locked-mode", "--configfile", Path.Combine(source, "NuGet.Config")], source);
            if (updateLock) File.Copy(Path.Combine(source, "packages.lock.json"), Path.Combine(original, "packages.lock.json"), overwrite: true);
            // The AOT linker locates MSVC through vswhere under ProgramFiles(x86) (POSIX shells drop that variable),
            // and vcvarsall then expects vswhere on PATH.
            var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
            await Run(dotnet, ["publish", project, "--configuration", "Release", "--no-restore", "-p:PathMap=" + source + "=/_/insight-windows"], source,
                new Dictionary<string, string?>
                {
                    ["ProgramFiles(x86)"] = programFiles,
                    ["PATH"] = Path.Combine(programFiles, "Microsoft Visual Studio", "Installer") + Path.PathSeparator + Environment.GetEnvironmentVariable("PATH"),
                });
            var bytes = File.ReadAllBytes(Path.Combine(source, "bin", "Release", "net10.0", "win-x64", "publish", Executable));
            WriteFile(output, bytes);
            WriteProvenance(Path.Combine(Path.GetDirectoryName(output)!, "provenance.json"), new
            {
                schema = 1,
                sdk = await Capture(dotnet, ["--version"], source),
                target = "net10.0 win-x64 Native AOT",
                inputs = Inputs(original, [.. sources, "packages.lock.json"]),
                sha256 = Sha256(bytes),
                size = bytes.Length,
            });
            Console.WriteLine("INSIGHT_WINDOWS_HELPER=" + output);
        });
    }
}
