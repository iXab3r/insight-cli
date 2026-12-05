using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;

/// Offline proof of the packed tarball: a locked project install and a global install with the CLI, its skills,
/// JSON/RPC, permission refusal and paths with spaces and Unicode. Owned temporary folders only; the CLI's AppData
/// is redirected, so no real profile is touched.
public static class PackageCheck
{
    private static readonly string[] PackedFiles =
    [
        "README.md", "SKILL.md", "LICENSE", ".cli-package-build.json", "skill-bundle/manifest.json", "skills/insight-re/SKILL.md",
        "dist/src/bin.js", "dist/src/persistent-client.js", "dist/src/persistent-client.d.ts", "dist/src/queries.js", "dist/src/mutations.js",
        "dist/src/sdk.js", "dist/src/extensions.js", "dist/src/tool-runtime/supervisor.js", "dist/src/tool-runtime/installer.js",
        "references/queries.json", "references/mutations.json", "references/native/InsightServerMain.java",
        "references/native/InsightResearchView.java", "runtime/GhidraMCP-7.0.0.jar", "runtime/GhidraMCP-LICENSE", "runtime/GhidraMCP-NOTICE",
        "runtime/provenance.json", "runtime/tool-catalog.json", "runtime/toolbox.json",
    ];

    public static async Task Run(BuildContext context, PackedArchive packed)
    {
        var proof = Directory.CreateTempSubdirectory("ip-").FullName;
        var endpointData = OperatingSystem.IsWindows()
            ? Directory.CreateTempSubdirectory("ip-control-").FullName
            // The Factory IPC socket lives under it; keep the path short.
            : Directory.CreateDirectory(Path.Combine("/tmp", "ip-control-" + Guid.NewGuid().ToString("N")[..8])).FullName;
        try
        {
            var files = packed.Files.ToHashSet(StringComparer.Ordinal);
            foreach (var path in PackedFiles)
                if (!files.Contains(path)) throw new InvalidOperationException("Packed archive lacks " + path);
            if (files.Any(file => !file.StartsWith("node_modules/", StringComparison.Ordinal)
                                  && (file.Contains("/tests/") || file.EndsWith(".ts", StringComparison.Ordinal) && !file.EndsWith(".d.ts", StringComparison.Ordinal))))
                throw new InvalidOperationException("Packed archive contains tests or TypeScript sources.");
            if (!OperatingSystem.IsWindows()
                && (packed.Entry["files"]!.AsArray().First(file => file!["path"]!.GetValue<string>() == "dist/src/bin.js")!["mode"]!.GetValue<int>() & 0b111_111_111) != 0b111_101_101)
                throw new InvalidOperationException("Packed CLI entrypoint must be executable.");

            var install = Directory.CreateDirectory(Path.Combine(proof, "installed spaces-Ω")).FullName;
            var artifacts = Directory.CreateDirectory(Path.Combine(install, "artifacts")).FullName;
            var archive = Path.Combine(artifacts, Path.GetFileName(packed.Path));
            File.Copy(packed.Path, archive);
            var cli = Json.ReadObject(Path.Combine(context.PackageRoot, "package.json"));
            var version = cli["version"]!.GetValue<string>();
            var packageFile = "file:artifacts/" + Path.GetFileName(archive);
            var manifest = new JsonObject
            {
                ["name"] = "isolated-insight-proof", ["version"] = "1.0.0", ["private"] = true, ["type"] = "module",
                ["dependencies"] = new JsonObject { ["@eyeauras/insight-cli"] = packageFile },
                ["devDependencies"] = Json.ReadObject(Path.Combine(context.RepoRoot, "package.json"))["devDependencies"]!.DeepClone(),
            };
            var lockfile = Json.ReadObject(Path.Combine(context.RepoRoot, "package-lock.json"));
            lockfile["name"] = "isolated-insight-proof";
            lockfile["version"] = "1.0.0";
            var packages = lockfile["packages"]!.AsObject();
            packages[""] = manifest.DeepClone();
            foreach (var name in packages.Where(item => item.Value!["link"] is not null || item.Key.StartsWith("skills/", StringComparison.Ordinal))
                         .Select(item => item.Key).ToArray())
                packages.Remove(name);
            packages["node_modules/@eyeauras/insight-cli"] = new JsonObject
            {
                ["version"] = version, ["resolved"] = packageFile, ["integrity"] = Integrity(archive),
                ["dependencies"] = cli["dependencies"]!.DeepClone(), ["engines"] = cli["engines"]!.DeepClone(),
                ["bin"] = cli["bin"]!.DeepClone(), ["license"] = cli["license"]!.DeepClone(),
            };
            Json.Write(Path.Combine(install, "package.json"), manifest);
            Json.Write(Path.Combine(install, "package-lock.json"), lockfile);
            await context.Run("npm", ["ci", "--offline", "--ignore-scripts", "--no-audit", "--no-fund"], install);

            // Global npm ignores lockfiles: everything must come from the bundled tarball alone.
            var globalPrefix = Directory.CreateDirectory(Path.Combine(proof, "global spaces-Ω")).FullName;
            await context.Run("npm", ["install", "--global", "--prefix", globalPrefix, "--cache", Path.Combine(proof, "empty-npm-cache"), "--offline",
                "--no-update-notifier", "--ignore-scripts", "--no-audit", "--no-fund", archive], install);
            await context.Capture("npm", ["ls", "--global", "--prefix", globalPrefix, "--all", "--json"], install);
            var globalCli = Path.Combine(globalPrefix, OperatingSystem.IsWindows() ? "" : "lib", "node_modules", "@eyeauras", "insight-cli");
            await Help(context, proof, Path.Combine(globalCli, "node_modules", "@eyeauras", "cli-factory", "dist", "src", "index.js"),
                Path.Combine(globalCli, "dist", "src", "bin.js"), endpointData);
            var installedCli = Path.Combine(install, "node_modules", "@eyeauras", "insight-cli");
            await Help(context, install, Path.Combine(installedCli, "node_modules", "@eyeauras", "cli-factory", "dist", "src", "index.js"),
                Path.Combine(installedCli, "dist", "src", "bin.js"), endpointData);

            var proofs = Path.Combine(context.RepoRoot, "build", "Package");
            foreach (var test in new[] { "installed.proof.mjs", "research.proof.mjs" })
            {
                File.Copy(Path.Combine(proofs, test), Path.Combine(install, test));
                await context.Run("node", ["--test", test], install, new Dictionary<string, string?> { ["INSIGHT_PROOF_VERSION"] = version });
            }
            Console.WriteLine("Packed isolated/global installs: npm ls, skills/resources, profile/JSON/RPC, permission refusal and spaces/Unicode PASS");
        }
        finally
        {
            Directory.Delete(endpointData, recursive: true);
            Directory.Delete(proof, recursive: true);
        }
    }

    /// npm's lock entry integrity of a tarball.
    public static string Integrity(string archive) => "sha512-" + Convert.ToBase64String(SHA512.HashData(File.ReadAllBytes(archive)));

    /// `--help` of an installed CLI with its AppData redirected into the owned folder, then its IPC owner stopped.
    private static async Task Help(BuildContext context, string directory, string factory, string bin, string endpointData)
    {
        var environment = Path.Combine(directory, "proof-environment-" + Guid.NewGuid().ToString("N")[..8] + ".mjs");
        await File.WriteAllTextAsync(environment,
            $"import{{AppArguments}}from {JsonSerializer.Serialize(new Uri(factory).AbsoluteUri)};const original=AppArguments.CurrentEnvironment;" +
            $"AppArguments.CurrentEnvironment=()=>({{...original(),EnvironmentAppData:{JsonSerializer.Serialize(endpointData)},EnvironmentLocalAppData:{JsonSerializer.Serialize(endpointData)}}});");
        string[] arguments = ["--import", new Uri(environment).AbsoluteUri, bin];
        try
        {
            if (!(await context.Capture("node", [.. arguments, "--help"], directory)).Contains("insight-cli"))
                throw new InvalidOperationException("Installed CLI help does not name insight-cli: " + bin);
        }
        finally
        {
            await context.Run("node", [.. arguments, "ipc-server", "stop"], directory);
        }
    }
}
