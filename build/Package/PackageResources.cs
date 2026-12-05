using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

/// Package resources prepared after compilation: the npm README, executable modes, skill references,
/// the skill bundle and the Factory build manifest.
public static partial class PackageResources
{
    private const string GitHubBase = "https://github.com/iXab3r/insight-cli/blob/main/";

    /// The npm README is the root README with repository-relative links pointing at GitHub.
    public static string PackageReadme(string source) =>
        RelativeLink().Replace(source.Replace("\r\n", "\n"), match =>
        {
            var target = match.Groups[1].Value;
            return AbsoluteTarget().IsMatch(target) ? match.Value : "](" + new Uri(new Uri(GitHubBase), target).AbsoluteUri + ")";
        });

    /// Writes only a changed copy, so a checkout with CRLF line endings stays unmodified.
    public static void SyncReadme(BuildContext context)
    {
        var destination = Path.Combine(context.PackageRoot, "README.md");
        var readme = PackageReadme(File.ReadAllText(Path.Combine(context.RepoRoot, "README.md")));
        if (File.ReadAllText(destination).Replace("\r\n", "\n") != readme) File.WriteAllText(destination, readme);
    }

    public static async Task Prepare(BuildContext context)
    {
        SyncReadme(context);
        // TypeScript's output mode otherwise depends on whether the file already existed.
        if (!OperatingSystem.IsWindows())
            foreach (var file in new[] { "dist/src/bin.js", "runtime/native/process-identity-darwin-arm64", "runtime/native/binary/insight-binary-darwin-arm64" })
                File.SetUnixFileMode(Path.Combine(context.PackageRoot, file), (UnixFileMode)Convert.ToInt32("755", 8));
        PrepareToolbox(context.PackageRoot);
        await WriteBuildManifest(context, context.PackageRoot);
    }

    /// Factory's `.cli-package-build.json` names the packaged files; Factory owns its format.
    public static Task WriteBuildManifest(BuildContext context, string packageRoot) =>
        context.Run("node", ["-e", "import('@eyeauras/cli-factory-ipc/build').then(m=>m.writePackageBuildManifest(process.argv[1]))", packageRoot], packageRoot);

    /// Copies each skill's declared resources next to it and collects every skill with the files it links into `skill-bundle`.
    public static void PrepareToolbox(string root)
    {
        var inventory = Json.ReadObject(Path.Combine(root, "runtime", "toolbox.json"));
        var version = Json.ReadObject(Path.Combine(root, "package.json"))["version"]!.GetValue<string>();
        var skills = inventory["skills"]!.AsArray().Select(node => node!.AsObject()).ToArray();
        var resources = new List<(string Name, string Directory, HashSet<string> Files)>();
        foreach (var skill in skills)
        {
            var name = skill["name"]!.GetValue<string>();
            var entry = Path.GetFullPath(Path.Combine(root, skill["path"]!.GetValue<string>()));
            var directory = Path.GetDirectoryName(entry)!;
            // Generated resources are copies from one canonical source, not separately edited manuals.
            var references = Path.Combine(directory, "references");
            if (name != "insight-cli" && Directory.Exists(references)) Directory.Delete(references, recursive: true);
            foreach (var (destination, source) in skill["resources"]!.AsObject())
            {
                var output = Path.Combine(directory, destination);
                Directory.CreateDirectory(Path.GetDirectoryName(output)!);
                File.Copy(Path.Combine(root, source!.GetValue<string>()), output, overwrite: true);
            }
            var files = new HashSet<string>(StringComparer.Ordinal);
            CollectLinks(entry, files);
            resources.Add((name, directory, files));
        }
        var bundle = Path.Combine(root, "skill-bundle");
        if (Directory.Exists(bundle)) Directory.Delete(bundle, recursive: true);
        foreach (var (name, directory, files) in resources)
            foreach (var source in files)
            {
                var destination = Path.Combine(bundle, name, Path.GetRelativePath(directory, source));
                Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
                File.Copy(source, destination);
            }
        Json.Write(Path.Combine(bundle, "manifest.json"), new JsonObject
        {
            ["schema"] = 1,
            ["package"] = "@eyeauras/insight-cli",
            ["version"] = version,
            ["skills"] = new JsonArray(skills.Select(skill => (JsonNode?)skill["name"]!.GetValue<string>()).ToArray()),
        });
    }

    /// The Markdown file and every local file it links to, following linked Markdown.
    private static void CollectLinks(string file, HashSet<string> visited)
    {
        if (!visited.Add(file)) return;
        foreach (Match match in MarkdownLink().Matches(File.ReadAllText(file)))
        {
            var link = match.Groups[1].Value;
            if (ExternalLink().IsMatch(link)) continue;
            var target = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(file)!, link.Split('#')[0]));
            if (target.EndsWith(".md", StringComparison.Ordinal)) CollectLinks(target, visited);
            else visited.Add(target);
        }
    }

    [GeneratedRegex(@"\]\(([^\s)]+)\)")]
    private static partial Regex RelativeLink();

    [GeneratedRegex(@"^(?:[a-z][a-z0-9+.-]*:|//|#)", RegexOptions.IgnoreCase)]
    private static partial Regex AbsoluteTarget();

    [GeneratedRegex(@"\]\(([^)]+)\)")]
    private static partial Regex MarkdownLink();

    [GeneratedRegex("^[a-z][a-z0-9+.-]*:|^#")]
    private static partial Regex ExternalLink();
}
