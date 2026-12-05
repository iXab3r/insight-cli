using Cake.Frosting;
using static NativeBuild;

/// Maintainer-only. Consumers use the prebuilt DLL and the existing private .NET runtime.
[TaskName("BuildManagedHelper")]
[TaskDescription("Build runtime/managed/insight-managed (Insight.Managed + dnlib) and its provenance.json (--output, optional --dotnet).")]
public sealed class BuildManagedHelperTask : AsyncFrostingTask<BuildContext>
{
    public override async Task RunAsync(BuildContext context)
    {
        var dotnet = Tool(context, "dotnet", "dotnet");
        var output = RequiredPath(context, "output");
        var source = Path.Combine(ManagedRoot(context), "insight-managed");
        string[] names = ["Program.cs", "Insight.Managed.csproj", "NuGet.Config", "packages.lock.json"];
        string[] shipped = ["Insight.Managed.dll", "Insight.Managed.deps.json", "Insight.Managed.runtimeconfig.json", "dnlib.dll"];
        await InTemporaryDirectory("insight-managed-build-", async root =>
        {
            CopyInputs(source, root, names);
            await Run(dotnet, ["build", Path.Combine(root, "Insight.Managed.csproj"), "--configuration", "Release", "-p:RestoreLockedMode=true", "-p:PathMap=" + root + "=/_/insight-managed", "--nologo"], context.RepoRoot);
            var files = new Dictionary<string, object>();
            foreach (var name in shipped)
            {
                var bytes = File.ReadAllBytes(Path.Combine(root, "bin", "Release", "net10.0", name));
                WriteFile(Path.Combine(output, name), bytes);
                files[name] = new { sha256 = Sha256(bytes), size = bytes.Length };
            }
            WriteProvenance(Path.Combine(output, "provenance.json"), new
            {
                schema = 1,
                sdk = await Capture(dotnet, ["--version"], context.RepoRoot),
                target = "net10.0",
                sourceLicense = "MIT",
                inputs = Inputs(source, names),
                files,
                targetExecution = false,
                dependencies = new
                {
                    dnlib = new
                    {
                        version = "4.5.0",
                        nupkgSha256 = "63bc2f9579568204cc8b30fa9f6700a231bcf868a8032e09118887af3eafee58",
                        url = "https://api.nuget.org/v3-flatcontainer/dnlib/4.5.0/dnlib.4.5.0.nupkg",
                        license = "MIT",
                    },
                },
            });
        });
    }
}
