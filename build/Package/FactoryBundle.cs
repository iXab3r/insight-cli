using System.Formats.Tar;
using System.IO.Compression;
using System.Text.Json.Nodes;

/// The `npm pack --json` entry of a packed tarball.
public sealed record PackedArchive(string Path, JsonObject Entry)
{
    public IEnumerable<string> Files => Entry["files"]!.AsArray().Select(file => file!["path"]!.GetValue<string>());
}

/// The standalone package: the whole locked runtime graph is bundled, including keyring's native binaries for every
/// platform Factory supports, so a global install needs no registry.
public static class FactoryBundle
{
    /// npm ci installs only the current platform's keyring binary; the others are locked optional packages.
    private static IEnumerable<(string Path, string Resolved)> PlatformPackages(BuildContext context, JsonObject lockfile)
    {
        var keyring = Json.ReadObject(Path.Combine(context.RepoRoot, "node_modules", "@napi-rs", "keyring", "package.json"));
        return keyring["optionalDependencies"]!.AsObject().Select(dependency =>
        {
            var path = "node_modules/" + dependency.Key;
            return (path, lockfile["packages"]![path]!["resolved"]!.GetValue<string>());
        }).ToArray();
    }

    /// npm pack each platform package into the directory; offline, npm takes it from its cache.
    private static async Task<List<(string Path, string Archive)>> PlatformArchives(BuildContext context, JsonObject lockfile, string directory, bool offline)
    {
        var archives = new List<(string, string)>();
        foreach (var (path, resolved) in PlatformPackages(context, lockfile))
        {
            string[] arguments = ["pack", resolved, "--ignore-scripts", "--json", "--pack-destination", directory, .. offline ? new[] { "--offline" } : []];
            var packed = JsonNode.Parse(await context.Capture("npm", arguments, directory))!.AsArray()[0]!;
            archives.Add((path, Path.Combine(directory, packed["filename"]!.GetValue<string>())));
        }
        return archives;
    }

    /// Network step: puts the other platforms' locked keyring archives into the npm cache for offline packing.
    public static async Task Cache(BuildContext context)
    {
        var work = Directory.CreateTempSubdirectory("insight-factory-cache-").FullName;
        try
        {
            await PlatformArchives(context, Json.ReadObject(Path.Combine(context.RepoRoot, "package-lock.json")), work, offline: false);
        }
        finally
        {
            Directory.Delete(work, recursive: true);
        }
        Console.WriteLine("Platform archives cached.");
    }

    /// Packs a standalone staging tree into the destination: npm omits hoisted bundles when packing a workspace.
    public static async Task<PackedArchive> Pack(BuildContext context, string destination)
    {
        Directory.CreateDirectory(destination);
        var work = Directory.CreateTempSubdirectory("insight-pack-").FullName;
        try
        {
            var stage = Directory.CreateDirectory(Path.Combine(work, "package")).FullName;
            var downloads = Directory.CreateDirectory(Path.Combine(work, "downloads")).FullName;
            var manifest = Json.ReadObject(Path.Combine(context.PackageRoot, "package.json"));
            var lockfile = Json.ReadObject(Path.Combine(context.RepoRoot, "package-lock.json"));
            foreach (var file in manifest["files"]!.AsArray().Select(node => node!.GetValue<string>()).Prepend("package.json"))
                Copy(Path.Combine(context.PackageRoot, file), Path.Combine(stage, file));
            // Bundle the whole locked runtime graph. Otherwise a fresh global install still
            // needs registry metadata for unbundled ranges, which npm ci does not cache.
            manifest["bundleDependencies"] = new JsonArray(manifest["dependencies"]!.AsObject().Select(dependency => (JsonNode?)dependency.Key).ToArray());
            Json.Write(Path.Combine(stage, "package.json"), manifest);
            lockfile["name"] = manifest["name"]!.DeepClone();
            lockfile["version"] = manifest["version"]!.DeepClone();
            var packages = lockfile["packages"]!.AsObject();
            packages[""] = manifest.DeepClone();
            foreach (var name in packages.Where(item => item.Value!["link"] is not null || item.Key.StartsWith("skills/", StringComparison.Ordinal))
                         .Select(item => item.Key).ToArray())
                packages.Remove(name);
            Json.Write(Path.Combine(stage, "package-lock.json"), lockfile);
            await context.Run("npm", ["ci", "--offline", "--ignore-scripts", "--omit=dev", "--no-audit", "--no-fund"], stage);
            foreach (var (path, archive) in await PlatformArchives(context, lockfile, downloads, offline: true))
                Extract(archive, Path.Combine(stage, path));
            // Invalidate npm's install-tree cache after adding the other platform payloads.
            File.Delete(Path.Combine(stage, "node_modules", ".package-lock.json"));
            await PackageResources.WriteBuildManifest(context, stage);
            var packed = JsonNode.Parse(await context.Capture("npm", ["pack", "--ignore-scripts", "--json", "--pack-destination", destination], stage))!
                .AsArray()[0]!.AsObject();
            var result = new PackedArchive(Path.Combine(destination, packed["filename"]!.GetValue<string>()), packed);
            Console.WriteLine(result.Path);
            return result;
        }
        finally
        {
            Directory.Delete(work, recursive: true);
        }
    }

    private static void Copy(string source, string destination)
    {
        if (File.Exists(source))
        {
            Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
            File.Copy(source, destination);
            return;
        }
        foreach (var file in Directory.EnumerateFiles(source, "*", SearchOption.AllDirectories))
            Copy(file, Path.Combine(destination, Path.GetRelativePath(source, file)));
    }

    /// Extracts an npm tarball without its top-level folder.
    private static void Extract(string archive, string destination)
    {
        using var reader = new TarReader(new GZipStream(File.OpenRead(archive), CompressionMode.Decompress));
        while (reader.GetNextEntry() is { } entry)
        {
            if (entry.EntryType is not (TarEntryType.RegularFile or TarEntryType.V7RegularFile)) continue;
            var relative = entry.Name.Split('/', 2);
            if (relative.Length < 2) continue;
            var output = Path.Combine(destination, relative[1]);
            Directory.CreateDirectory(Path.GetDirectoryName(output)!);
            entry.ExtractToFile(output, overwrite: true);
        }
    }
}
