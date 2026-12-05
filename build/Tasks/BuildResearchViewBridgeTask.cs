using Cake.Frosting;
using static NativeBuild;

/// Maintainer-only additive patch of the upstream GhidraMCP bridge; never modifies Factory.
[TaskName("BuildResearchViewBridge")]
[TaskDescription("Patch the upstream GhidraMCP-7.0.0.jar with the research-view services into runtime/GhidraMCP-7.0.0.jar and write its provenance (--input, --java, --ghidra-home, --output, --receipt).")]
public sealed class BuildResearchViewBridgeTask : AsyncFrostingTask<BuildContext>
{
    private const string Patcher = "build/Native/InstallResearchView.java";
    private const string Builder = "build/Tasks/BuildResearchViewBridgeTask.cs";

    public override async Task RunAsync(BuildContext context)
    {
        var input = RequiredPath(context, "input");
        var java = RequiredPath(context, "java");
        var ghidraHome = RequiredPath(context, "ghidra-home");
        var output = RequiredPath(context, "output");
        var receipt = RequiredPath(context, "receipt");
        var jars = Directory.EnumerateFiles(Path.Combine(ghidraHome, "Ghidra"), "*.jar", SearchOption.AllDirectories)
            .Where(jar => Path.GetFileName(Path.GetDirectoryName(jar)) == "lib").Order(StringComparer.Ordinal).ToList();
        var asm = jars.First(jar => Path.GetFileName(jar) == "asm-9.7.1.jar");
        var helpers = new[] { "InsightResearchView", "InsightStringAnchors", "InsightAnchorScan", "InsightFunctionBoundaries", "InsightPeRanges" }
            .Select(name => "skills/ghidra-coordinator/references/native/" + name + ".java").ToArray();
        var javac = Path.Combine(Path.GetDirectoryName(java)!, OperatingSystem.IsWindows() ? "javac.exe" : "javac");
        string Repo(string relative) => Path.Combine(context.RepoRoot, relative);
        await InTemporaryDirectory("iv-build-", async temporary =>
        {
            await Run(javac, ["-proc:none", "-g:none", "-cp", string.Join(Path.PathSeparator, [input, .. jars]), "-d", temporary, .. helpers.Select(Repo), Repo(Patcher)], context.RepoRoot);
            await Run(java, ["-cp", string.Join(Path.PathSeparator, temporary, asm), "InstallResearchView", input, temporary, output], context.RepoRoot);
            var inputs = new Dictionary<string, string>();
            foreach (var path in helpers.Append(Patcher).Append(Builder)) inputs[path] = Sha256(Repo(path));
            WriteProvenance(receipt, new
            {
                schema = 1,
                upstreamSha256 = Sha256(input),
                upstreamGitArtifact = "6e4bfc9:skills/ghidra-coordinator/runtime/GhidraMCP-7.0.0.jar",
                sha256 = Sha256(output),
                inputs,
                asm = new { version = "9.7.1", sha256 = Sha256(asm) },
                jdk = await Capture(java, ["--version"], context.RepoRoot),
                change = "Add annotated ReadOnly services for research-view, indexed function entries raw string anchors and PE runtime boundaries to the pinned AnnotationScanner constructor; all other upstream class bytes unchanged except ZIP container metadata",
                endpoint = "/insight/research-view/v1",
                endpoints = new[] { "/insight/research-view/v1", "/insight/function-entries/v1", "/insight/string-anchors/v1", "/insight/function-boundaries/v1" },
            });
            Console.WriteLine("Prepared research-view bridge " + Sha256(output));
        });
    }
}
