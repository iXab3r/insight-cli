using System.Text.RegularExpressions;

/// Sets the one product version everywhere it is committed: the package, its lock entry and the skill headings.
public static partial class ReleaseVersion
{
    private const string Workspace = "skills/ghidra-coordinator";

    public static (string Previous, string Version) Set(string root, string? version)
    {
        if (version is null || !StableVersion().IsMatch(version)) throw new ArgumentException("Expected a stable version (--package-version=x.y.z).");
        var packagePath = Path.Combine(root, Workspace, "package.json");
        var lockPath = Path.Combine(root, "package-lock.json");
        var manifest = Json.ReadObject(packagePath);
        var lockfile = Json.ReadObject(lockPath);
        var previous = manifest["version"]!.GetValue<string>();
        var skills = Json.ReadObject(Path.Combine(root, Workspace, "runtime", "toolbox.json"))["skills"]!.AsArray()
            .Select(skill => (Path: Path.Combine(root, Workspace, skill!["path"]!.GetValue<string>()), Title: skill["title"]!.GetValue<string>()));
        // Every heading is replaced in memory first, so a missing one leaves all files unchanged.
        var headings = skills.Select(skill =>
        {
            var lines = File.ReadAllText(skill.Path).Replace("\r\n", "\n").Split('\n');
            var at = Array.IndexOf(lines, $"# {skill.Title} {previous}");
            if (at < 0) throw new InvalidOperationException("Missing original skill heading: " + skill.Path);
            lines[at] = $"# {skill.Title} {version}";
            return (skill.Path, Text: string.Join('\n', lines));
        }).ToArray();
        manifest["version"] = version;
        lockfile["packages"]![Workspace]!["version"] = version;
        Json.Write(packagePath, manifest);
        Json.Write(lockPath, lockfile);
        foreach (var (path, text) in headings) File.WriteAllText(path, text);
        return (previous, version);
    }

    [GeneratedRegex(@"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")]
    public static partial Regex StableVersion();
}
