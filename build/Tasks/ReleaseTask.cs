using System.Text.Json;
using Cake.Frosting;

/// <summary>
/// CI entry for verification and npm release (`--release-mode verify|dry-run|stage|verify-registry`). The release
/// script runs with a clean environment, an empty npm configuration and the npm version the repository pins; only
/// staging receives NPM_TOKEN.
/// </summary>
[TaskName("Release")]
[TaskDescription("Verify the package or stage an npm release (--release-mode verify|dry-run|stage|verify-registry).")]
public sealed class ReleaseTask : AsyncFrostingTask<BuildContext>
{
    private static readonly string[] Modes = ["verify", "dry-run", "stage", "verify-registry"];
    private static readonly string[] Kept = ["PATH", "Path", "HOME", "USERPROFILE", "TEMP", "TMP", "TMPDIR", "RELEASE_REVISION", "LANG", "LC_ALL",
        "SystemRoot", "ComSpec", "APPDATA", "LOCALAPPDATA"];

    public override async Task RunAsync(BuildContext context)
    {
        var mode = context.ReleaseMode;
        if (!Modes.Contains(mode)) throw new ArgumentException("Use --release-mode verify, dry-run, stage or verify-registry.");
        var output = Path.Combine(context.RepoRoot, "output", "release");
        if (Directory.Exists(output)) Directory.Delete(output, recursive: true);
        var tools = Directory.CreateTempSubdirectory("insight-release-tools-").FullName;
        try
        {
            var userConfig = Path.Combine(tools, "npmrc");
            var globalConfig = Path.Combine(tools, "global-npmrc");
            File.WriteAllText(userConfig, "");
            File.WriteAllText(globalConfig, "");
            // Every variable not kept is cleared; null removes it from the child's environment.
            var environment = Environment.GetEnvironmentVariables().Keys.Cast<string>()
                .Where(key => !Kept.Contains(key, StringComparer.OrdinalIgnoreCase))
                .ToDictionary(key => key, string? (_) => null);
            environment["CI"] = "true";
            environment["GIT_CONFIG_COUNT"] = "1";
            environment["GIT_CONFIG_KEY_0"] = "safe.directory";
            environment["GIT_CONFIG_VALUE_0"] = context.RepoRoot;
            environment["NPM_CONFIG_REGISTRY"] = "https://registry.npmjs.org/";
            environment["NPM_CONFIG_USERCONFIG"] = userConfig;
            environment["NPM_CONFIG_GLOBALCONFIG"] = globalConfig;

            var pinned = JsonDocument.Parse(File.ReadAllText(Path.Combine(context.RepoRoot, "package.json")))
                .RootElement.GetProperty("packageManager").GetString()!;
            var prefix = Path.Combine(tools, "npm");
            await context.Run("npm", ["install", "--global", "--prefix", prefix, "--no-audit", "--no-fund", "--ignore-scripts", pinned], environment);
            var bin = OperatingSystem.IsWindows() ? prefix : Path.Combine(prefix, "bin");
            environment["PATH"] = bin + Path.PathSeparator + Environment.GetEnvironmentVariable("PATH");
            if (mode == "stage") environment["NPM_TOKEN"] = Environment.GetEnvironmentVariable("NPM_TOKEN");
            await context.Run("node", ["scripts/release.mjs", mode], environment);
        }
        finally
        {
            if (mode != "verify" && Directory.Exists(output))
                Console.WriteLine("##teamcity[publishArtifacts 'output/release/* => npm-release.zip']");
            Directory.Delete(tools, recursive: true);
        }
    }
}
