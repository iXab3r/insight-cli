using Cake.Frosting;
using static NativeBuild;

/// Maintainer-only, against the exact pinned dnSpyEx runtime; consumers need no SDK/compiler.
[TaskName("BuildDnSpyExtension")]
[TaskDescription("Build runtime/native/dnspy-extension/Insight.DnSpy.x.dll and its provenance.json against a dnSpyEx bin folder (--runtime, --output, optional --dotnet).")]
public sealed class BuildDnSpyExtensionTask : AsyncFrostingTask<BuildContext>
{
    public override async Task RunAsync(BuildContext context)
    {
        var dotnet = Tool(context, "dotnet", "dotnet");
        var runtime = RequiredPath(context, "runtime");
        var output = RequiredPath(context, "output");
        var original = Path.Combine(NativeRoot(context), "dnspy-extension");
        string[] names = ["Bridge.cs", "Insight.DnSpy.csproj", "NuGet.Config", "packages.lock.json", "upstream-public-build.snk", "vendor-files.json"];
        string[] references = ["dnSpy.Contracts.DnSpy", "dnSpy.Contracts.Logic", "dnSpy.Contracts.Debugger", "dnSpy.Contracts.Debugger.DotNet", "dnSpy.Contracts.Debugger.DotNet.CorDebug", "dnSpy.Debugger.DotNet.Metadata", "dnlib", "System.ComponentModel.Composition"];
        await InTemporaryDirectory("insight-dnspy-build-", async root =>
        {
            CopyInputs(original, root, names);
            await Run(dotnet, ["build", Path.Combine(root, "Insight.DnSpy.csproj"), "--configuration", "Release", "-p:RestoreLockedMode=true", "-p:DnSpyRuntime=" + runtime, "-p:PathMap=" + root + "=/_/dnspy-extension", "--nologo"], context.RepoRoot);
            var bytes = File.ReadAllBytes(Path.Combine(root, "bin", "Release", "net10.0-windows", "Insight.DnSpy.x.dll"));
            WriteFile(Path.Combine(output, "Insight.DnSpy.x.dll"), bytes);
            WriteProvenance(Path.Combine(output, "provenance.json"), new
            {
                schema = 1,
                sdk = await Capture(dotnet, ["--version"], context.RepoRoot),
                target = "net10.0-windows",
                sourceLicense = "MIT",
                inputs = Inputs(original, names),
                contracts = Inputs(runtime, references.Select(name => name + ".dll")),
                sha256 = Sha256(bytes),
                size = bytes.Length,
            });
        });
    }
}
