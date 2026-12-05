using System.Numerics;
using System.Security.Cryptography;
using System.Text.Json.Nodes;

/// Verified package build and staged npm publication. Approval stays an owner action on npm.
/// Every command runs with a clean environment, an empty npm configuration and the npm version the repository
/// pins; only staging receives NPM_TOKEN.
public static class Release
{
    public const string PackageName = "@eyeauras/insight-cli";
    private const string Registry = "https://registry.npmjs.org/";
    private static readonly string[] Modes = ["verify", "dry-run", "stage", "verify-registry"];
    private static readonly string[] Kept = ["PATH", "HOME", "USERPROFILE", "TEMP", "TMP", "TMPDIR", "LANG", "LC_ALL",
        "SystemRoot", "ComSpec", "APPDATA", "LOCALAPPDATA"];

    public static async Task Run(BuildContext context)
    {
        var mode = context.ReleaseMode;
        if (!Modes.Contains(mode)) throw new ArgumentException("Use --release-mode verify, dry-run, stage or verify-registry.");
        var revision = Environment.GetEnvironmentVariable("RELEASE_REVISION") ?? "";
        var token = Environment.GetEnvironmentVariable("NPM_TOKEN") ?? "";
        var output = Path.Combine(context.RepoRoot, "output", "release");
        if (Directory.Exists(output)) Directory.Delete(output, recursive: true);
        var temporary = Directory.CreateTempSubdirectory("insight-release-").FullName;
        try
        {
            var userConfig = Path.Combine(temporary, "npmrc");
            var globalConfig = Path.Combine(temporary, "global-npmrc");
            File.WriteAllText(userConfig, "");
            File.WriteAllText(globalConfig, "");
            // Every variable not kept is cleared; null removes it from the child's environment.
            var environment = BuildContext.NewEnvironment();
            foreach (var key in Environment.GetEnvironmentVariables().Keys.Cast<string>())
                if (!Kept.Contains(key, StringComparer.OrdinalIgnoreCase)) environment[key] = null;
            environment["CI"] = "true";
            environment["GIT_CONFIG_COUNT"] = "1";
            environment["GIT_CONFIG_KEY_0"] = "safe.directory";
            environment["GIT_CONFIG_VALUE_0"] = context.RepoRoot;
            environment["NPM_CONFIG_REGISTRY"] = Registry;
            environment["NPM_CONFIG_USERCONFIG"] = userConfig;
            environment["NPM_CONFIG_GLOBALCONFIG"] = globalConfig;
            context.CommandEnvironment = environment;

            var pinned = Json.ReadObject(Path.Combine(context.RepoRoot, "package.json"))["packageManager"]!.GetValue<string>();
            var npmPrefix = Path.Combine(temporary, "npm");
            await context.Run("npm", ["install", "--global", "--prefix", npmPrefix, "--no-audit", "--no-fund", "--ignore-scripts", pinned]);
            environment["PATH"] = (OperatingSystem.IsWindows() ? npmPrefix : Path.Combine(npmPrefix, "bin")) + Path.PathSeparator + Environment.GetEnvironmentVariable("PATH");

            Task<string> Git(params string[] arguments) => context.Capture("git", arguments);
            if (mode != "verify")
            {
                Require(System.Text.RegularExpressions.Regex.IsMatch(revision, "^[a-f0-9]{40}$"), "RELEASE_REVISION must be the full commit");
                Require(await Git("rev-parse", "HEAD") == revision, "RELEASE_REVISION differs from the checkout");
                Require(await Git("status", "--porcelain") == "", "A release requires a clean tree");
            }
            await RestoreTask.Execute(context);
            await CacheFactoryTask.Execute(context);
            await BuildTask.Execute(context);
            await TestTask.Execute(context);
            await PackTask.Execute(context);
            await PackageTestTask.Execute(context);
            Require(await Git("status", "--porcelain") == "", "The build changed the source tree");
            if (mode == "verify") return;

            Directory.CreateDirectory(output);
            var version = Json.ReadObject(Path.Combine(context.PackageRoot, "package.json"))["version"]!.GetValue<string>();
            var file = Path.GetFileName(context.Packed!.Path);
            var archive = Path.Combine(output, file);
            File.Copy(context.Packed.Path, archive);
            var bytes = File.ReadAllBytes(archive);
            var integrity = PackageCheck.Integrity(archive);
            Json.Write(Path.Combine(output, "release-manifest.json"), new JsonObject
            {
                ["schema"] = 1, ["name"] = PackageName, ["version"] = version, ["commit"] = revision, ["file"] = file,
                ["bytes"] = bytes.Length, ["sha256"] = Convert.ToHexStringLower(SHA256.HashData(bytes)), ["integrity"] = integrity,
            });
            void Receipt(string status, string? stageId = null) => Json.Write(Path.Combine(output, "release.json"), new JsonObject
            {
                ["status"] = status, ["stageId"] = stageId, ["revision"] = revision, ["name"] = PackageName, ["version"] = version, ["integrity"] = integrity,
            });
            Task<string> Npm(string[] arguments, string? secret = null)
            {
                Console.WriteLine("npm " + string.Join(' ', arguments.Take(2)));
                return context.Capture("npm", arguments, environment: new Dictionary<string, string?> { ["NPM_TOKEN"] = secret });
            }

            if (mode != "verify-registry")
            {
                RequireNewer(version, (await View("dist-tags"))!["latest"]!.GetValue<string>());
                await Smoke(context, archive, version, temporary);
            }
            if (mode == "dry-run")
            {
                await Npm(["publish", archive, "--dry-run", "--access", "public", "--tag", "latest", "--ignore-scripts"]);
                Receipt("dry-run-verified");
            }
            else if (mode == "stage")
            {
                Require((await Git("ls-remote", "origin", "refs/heads/main")).Split((char[]?)null, 2)[0] == revision, "Staging requires the current remote main");
                Require(token != "", "Staging requires NPM_TOKEN");
                File.WriteAllText(userConfig, "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n");
                var listed = JsonNode.Parse(await Npm(["stage", "list", PackageName, "--json"], token) is { Length: > 0 } list ? list : "[]")!.AsArray();
                Require(!listed.Any(item => item?["version"]?.GetValue<string>() == version), "This version already has a stage; inspect its receipt before retrying.");
                // A lost or malformed response leaves this receipt: the outcome is unknown, never retried here.
                Receipt("stage-upload-unknown");
                var response = await Npm(["stage", "publish", archive, "--json", "--access", "public", "--tag", "latest", "--ignore-scripts"], token);
                Console.WriteLine(response);
                var stageId = JsonNode.Parse(response)?[PackageName]?["stageId"]?.GetValue<string>()
                              ?? throw new InvalidOperationException("npm returned no stage ID; the upload outcome is unknown.");
                Receipt("awaiting-2fa-approval", stageId);
                Console.WriteLine($"Stage {stageId}: {PackageName}@{version}. Owner 2FA approval is required on npm.");
            }
            else if (mode == "verify-registry")
            {
                var published = await View(version);
                Require(published?["version"]?.GetValue<string>() == version, "The approved version is not in the registry");
                Require(published!["dist"]!["integrity"]!.GetValue<string>() == integrity, "Registry bytes differ from this reproducible build");
                Require((await View("dist-tags"))!["latest"]!.GetValue<string>() == version, "latest points elsewhere; no tag is changed automatically");
                await Smoke(context, $"{PackageName}@{version}", version, temporary);
                Receipt("published-verified");
            }
        }
        finally
        {
            if (mode != "verify" && Directory.Exists(output))
                Console.WriteLine("##teamcity[publishArtifacts 'output/release/* => npm-release.zip']");
            Directory.Delete(temporary, recursive: true);
        }
    }

    /// A registry document of the package (a version or `dist-tags`); null when it does not exist.
    private static async Task<JsonNode?> View(string field)
    {
        using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
        var url = field == "dist-tags" ? Registry + "-/package/@eyeauras%2finsight-cli/dist-tags" : Registry + "@eyeauras%2finsight-cli/" + field;
        using var response = await client.GetAsync(url);
        if (response.StatusCode == System.Net.HttpStatusCode.NotFound) return null;
        response.EnsureSuccessStatusCode();
        return JsonNode.Parse(await response.Content.ReadAsStringAsync());
    }

    /// Only a stable version newer than the published latest is released.
    public static void RequireNewer(string version, string latest)
    {
        Require(ReleaseVersion.StableVersion().IsMatch(version) && ReleaseVersion.StableVersion().IsMatch(latest), "Only stable versions are released");
        var (a, b) = (version.Split('.').Select(BigInteger.Parse).ToArray(), latest.Split('.').Select(BigInteger.Parse).ToArray());
        var different = Enumerable.Range(0, 3).FirstOrDefault(i => a[i] != b[i], -1);
        Require(different >= 0 && a[different] > b[different], $"Version {version} is not newer than the published {latest}");
    }

    /// Installs exactly as a user would and exercises the executable without native Ghidra.
    private static async Task Smoke(BuildContext context, string spec, string version, string temporary)
    {
        var prefix = Path.Combine(temporary, "global");
        var home = Directory.CreateDirectory(Path.Combine(temporary, "home")).FullName;
        await context.Run("npm", ["install", "--global", "--prefix", prefix, "--cache", Path.Combine(temporary, "cache"), "--ignore-scripts", spec]);
        var environment = new Dictionary<string, string?>
        {
            ["HOME"] = home, ["USERPROFILE"] = home, ["APPDATA"] = Path.Combine(home, "roaming"), ["LOCALAPPDATA"] = Path.Combine(home, "local"),
            ["XDG_CONFIG_HOME"] = Path.Combine(home, "config"), ["XDG_DATA_HOME"] = Path.Combine(home, "data"), ["XDG_CACHE_HOME"] = Path.Combine(home, "cache"),
            ["NPM_CONFIG_USERCONFIG"] = null, ["NPM_CONFIG_GLOBALCONFIG"] = null, ["NPM_CONFIG_REGISTRY"] = null, ["CI"] = null,
        };
        Task<string> Call(params string[] arguments) => OperatingSystem.IsWindows()
            ? context.Capture("node", [Path.Combine(prefix, "node_modules", "@eyeauras", "insight-cli", "dist", "src", "bin.js"), .. arguments], temporary, environment)
            : context.Capture(Path.Combine(prefix, "bin", "insight-cli"), arguments, temporary, environment);
        Require(await Call("--version") == version, "Installed CLI reports another version");
        Require((await Call("--help")).Contains("ghidra"), "Installed CLI help lacks ghidra");
        var skill = JsonNode.Parse(await Call("skill", "insight-re", "--json"))!;
        Require(File.ReadAllText(skill["path"]!.GetValue<string>()).Contains("Insight RE " + version), "Installed skill has another version");
        await Call("profile", "create", "release-check", "--json");
        await Call("--profile", "release-check", "permissions", "grant", "Update", "--json");
        var input = Path.Combine(temporary, "smoke.txt");
        File.WriteAllText(input, "Installed CLI checkpoint\n");
        var saved = JsonNode.Parse(await Call("--profile", "release-check", "artifacts", "save", input, "--json"))!;
        Require(saved["state"]!.GetValue<string>() == "saved" && File.ReadAllText(saved["path"]!.GetValue<string>()) == "Installed CLI checkpoint\n", "Installed CLI did not save the material");
        Require(JsonNode.Parse(await Call("--profile", "release-check", "ghidra", "status", "--json"))!["processes"]!.AsArray().Count == 0, "Installed CLI reports Ghidra processes");
        await Call("--profile", "release-check", "ipc-server", "stop");
    }

    private static void Require(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
