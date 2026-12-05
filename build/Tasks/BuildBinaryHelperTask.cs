using System.Formats.Tar;
using System.IO.Compression;
using System.Text.Json.Nodes;
using Cake.Frosting;
using static NativeBuild;

/// Maintainer-only (macOS host). Consumers receive the prebuilt helper, never a compiler or SDK.
[TaskName("BuildBinaryHelper")]
[TaskDescription("Build runtime/native/binary/insight-binary-darwin-arm64 (static LIEF 1.0.0) and its provenance.json (--sdk-archive, --source-archive, --output).")]
public sealed class BuildBinaryHelperTask : AsyncFrostingTask<BuildContext>
{
    private const string Name = "insight-binary-darwin-arm64";

    public override async Task RunAsync(BuildContext context)
    {
        var sdkArchive = RequiredPath(context, "sdk-archive");
        var sourceArchive = RequiredPath(context, "source-archive");
        var output = RequiredPath(context, "output");
        var source = Path.Combine(NativeRoot(context), "binary");
        var dependencies = JsonNode.Parse(File.ReadAllText(Path.Combine(source, "dependencies.json")))!;
        var names = new List<string> { "helper.cpp", "dependencies.json" };
        names.AddRange(dependencies["notices"]!.AsArray().Select(notice => notice!["path"]!.GetValue<string>()));
        await InTemporaryDirectory("insight-binary-build-", async root =>
        {
            File.Copy(Path.Combine(source, "helper.cpp"), Path.Combine(root, "helper.cpp"));
            Directory.CreateDirectory(Path.Combine(root, "sdk"));
            await using (var sdk = new GZipStream(File.OpenRead(sdkArchive), CompressionMode.Decompress))
                await TarFile.ExtractToDirectoryAsync(sdk, Path.Combine(root, "sdk"), overwriteFiles: false);
            await File.WriteAllBytesAsync(Path.Combine(root, "json.hpp"), await JsonHeader(sourceArchive));
            var lief = Path.Combine(root, "sdk", "LIEF-1.0.0-Darwin-arm64");
            var binary = Path.Combine(root, Name);
            await Run("/usr/bin/clang++", ["-std=c++17", "-O2", "-DNDEBUG", "-mmacosx-version-min=14.0", "-ffile-prefix-map=" + root + "=/_/insight-binary",
                "-I" + Path.Combine(lief, "include"), "-I" + root, Path.Combine(root, "helper.cpp"), Path.Combine(lief, "lib", "libLIEF.a"),
                "-Wl,-dead_strip", "-Wl,-reproducible", "-o", binary], context.RepoRoot);
            var bytes = File.ReadAllBytes(binary);
            var linked = (await Capture("/usr/bin/otool", ["-L", binary], context.RepoRoot)).Split('\n').Skip(1)
                .Where(line => line.Trim().Length > 0).Select(line => line.Trim().Split(' ')[0]).ToArray();
            WriteFile(Path.Combine(output, Name), bytes, executable: true);
            WriteProvenance(Path.Combine(output, "provenance.json"), new
            {
                schema = 1,
                compiler = FirstLine(await Capture("/usr/bin/clang++", ["--version"], context.RepoRoot)),
                platform = "darwin-arm64",
                minimumSystem = "macOS14+",
                sdkVersion = await Capture("/usr/bin/xcrun", ["--show-sdk-version"], context.RepoRoot),
                inputs = Inputs(source, names),
                files = new Dictionary<string, object> { [Name] = new { size = bytes.Length, sha256 = Sha256(bytes) } },
                sourceLicense = "MIT",
                dependencies = "dependencies.json",
                staticLibrary = dependencies["library"]!["sdk"],
                linkedSystemLibraries = linked,
            });
        });
    }

    /// LIEF's source archive bundles nlohmann/json as a nested zip; the helper needs only its single header.
    private static async Task<byte[]> JsonHeader(string sourceArchive)
    {
        await using var archive = new GZipStream(File.OpenRead(sourceArchive), CompressionMode.Decompress);
        await using var reader = new TarReader(archive);
        while (await reader.GetNextEntryAsync() is { } entry)
        {
            if (entry.Name != "LIEF-1.0.0/third-party/json-3.12.0.zip") continue;
            using var nested = new MemoryStream();
            await entry.DataStream!.CopyToAsync(nested);
            using var zip = new ZipArchive(nested);
            using var header = new MemoryStream();
            await using (var stream = zip.GetEntry("json-3.12.0/json.hpp")!.Open()) await stream.CopyToAsync(header);
            return header.ToArray();
        }
        throw new FileNotFoundException("LIEF-1.0.0/third-party/json-3.12.0.zip is not in " + sourceArchive);
    }
}
