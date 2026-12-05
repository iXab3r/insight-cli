using System.Text.Json.Nodes;
using Cake.Frosting;
using static NativeBuild;

/// Maintainer-only locked ClrMD helper build. Consumers reuse a private .NET runtime; no SDK is required.
[TaskName("BuildHeapHelper")]
[TaskDescription("Build runtime/managed/insight-heap (Insight.Heap + ClrMD closure) and its provenance.json (--output, optional --dotnet).")]
public sealed class BuildHeapHelperTask : AsyncFrostingTask<BuildContext>
{
    public override async Task RunAsync(BuildContext context)
    {
        var dotnet = Tool(context, "dotnet", "dotnet");
        var output = RequiredPath(context, "output");
        var source = Path.Combine(ManagedRoot(context), "insight-heap");
        var names = new List<string> { "Program.cs", "Insight.Heap.csproj", "NuGet.Config", "packages.lock.json", "dependencies.json" };
        var dependencies = JsonNode.Parse(File.ReadAllText(Path.Combine(source, "dependencies.json")))!["dependencies"]!.AsObject();
        foreach (var (_, dependency) in dependencies)
            foreach (var notice in dependency!["notices"]!.AsArray())
                names.Add(notice!["path"]!.GetValue<string>());
        await InTemporaryDirectory("insight-heap-build-", async root =>
        {
            CopyInputs(source, root, names);
            await Run(dotnet, ["build", Path.Combine(root, "Insight.Heap.csproj"), "--configuration", "Release", "-p:RestoreLockedMode=true", "-p:PathMap=" + root + "=/_/insight-heap", "--nologo"], context.RepoRoot);
            var built = Path.Combine(root, "bin", "Release", "net10.0");
            var files = new Dictionary<string, object>();
            foreach (var name in Directory.EnumerateFiles(built, "*", SearchOption.AllDirectories)
                         .Select(path => Path.GetRelativePath(built, path).Replace('\\', '/')).Order(StringComparer.Ordinal))
            {
                var bytes = File.ReadAllBytes(Path.Combine(built, name));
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
                liveAttachment = false,
                automaticSymbolLookup = false,
                dependencies = "dependencies.json",
            });
        });
    }
}
