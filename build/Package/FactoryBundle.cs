using System.Formats.Tar;
using System.IO.Compression;
using System.Text.Json.Nodes;

/// The standalone package: the whole locked runtime graph is bundled, including keyring's native binaries for every
/// platform Factory supports, so a global install needs no registry.
public static class FactoryBundle
{
    /// npm ci installs native binaries only for the build host. Koffi's install
    /// script needs a prebuild even on platforms that only use offline traffic analysis.
    private static IEnumerable<(string Path, string Resolved)> PlatformPackages(JsonObject lockfile)
    {
        var packages = lockfile["packages"]!.AsObject();
        var keyring = packages["node_modules/@napi-rs/keyring"]!["optionalDependencies"]!.AsObject();
        string Platform(string name)
        {
            var package = packages["node_modules/" + name]!;
            return $"{package["os"]![0]}-{package["cpu"]![0]}";
        }
        var supported = keyring.Select(item => Platform(item.Key)).ToHashSet();
        var koffi = packages["node_modules/koffi"]!["optionalDependencies"]!.AsObject()
            .Where(item => supported.Contains(Platform(item.Key)));
        return keyring.Concat(koffi).Select(dependency =>
        {
            var path = "node_modules/" + dependency.Key;
            return (path, packages[path]!["resolved"]!.GetValue<string>());
        }).ToArray();
    }

    /// Packs the prepared package tree (Compile's output) with its locked runtime graph into the destination; returns the tarball.
    public static async Task<string> Pack(BuildContext context, string package, string destination)
    {
        Directory.CreateDirectory(destination);
        var work = Directory.CreateTempSubdirectory("insight-pack-").FullName;
        try
        {
            var stage = Path.Combine(work, "package");
            var downloads = Directory.CreateDirectory(Path.Combine(work, "downloads")).FullName;
            Copy(package, stage);
            var manifest = Json.ReadObject(Path.Combine(stage, "package.json"));
            var lockfile = Json.ReadObject(Path.Combine(context.RepoRoot, "package-lock.json"));
            // Bundle the whole locked runtime graph, so a global install needs no registry.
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
            await context.Run("npm", ["ci", "--ignore-scripts", "--omit=dev", "--no-audit", "--no-fund"], stage);
            foreach (var (path, resolved) in PlatformPackages(lockfile))
            {
                var packed = JsonNode.Parse(await context.Capture("npm", ["pack", resolved, "--ignore-scripts", "--json", "--pack-destination", downloads], downloads))!.AsArray()[0]!;
                Extract(Path.Combine(downloads, packed["filename"]!.GetValue<string>()), Path.Combine(stage, path));
            }
            // Invalidate npm's install-tree cache after adding the other platform payloads.
            File.Delete(Path.Combine(stage, "node_modules", ".package-lock.json"));
            await PackageResources.WriteBuildManifest(context, stage);
            var tarball = JsonNode.Parse(await context.Capture("npm", ["pack", "--ignore-scripts", "--json", "--pack-destination", destination], stage))!
                .AsArray()[0]!["filename"]!.GetValue<string>();
            Console.WriteLine(Path.Combine(destination, tarball));
            return Path.Combine(destination, tarball);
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
