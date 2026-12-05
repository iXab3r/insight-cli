using System.Formats.Tar;
using System.IO.Compression;
using System.Runtime.InteropServices;
using CliWrap.Buffered;

/// <summary>
/// Node for the build. A Node 24 on PATH is used as is; otherwise the pinned release is downloaded once into
/// output/tools and put first on PATH, so CI needs only the .NET SDK and builds with one exact Node.
/// </summary>
public static class NodeRuntime
{
    public const string Version = "24.23.0";

    public static async Task Ensure(string repoRoot)
    {
        if (await Major() == "v24") return;
        var platform = OperatingSystem.IsWindows() ? "win" : OperatingSystem.IsMacOS() ? "darwin" : "linux";
        var architecture = RuntimeInformation.OSArchitecture == Architecture.Arm64 ? "arm64" : "x64";
        var name = $"node-v{Version}-{platform}-{architecture}";
        var tools = Path.Combine(repoRoot, "output", "tools");
        var home = Path.Combine(tools, name);
        if (!Directory.Exists(home))
        {
            Directory.CreateDirectory(tools);
            var archive = name + (OperatingSystem.IsWindows() ? ".zip" : ".tar.gz");
            Console.WriteLine($"Downloading Node {Version} ({archive})");
            using var http = new HttpClient();
            await using var download = await http.GetStreamAsync($"https://nodejs.org/dist/v{Version}/{archive}");
            var staging = Path.Combine(tools, name + ".partial");
            if (Directory.Exists(staging)) Directory.Delete(staging, recursive: true);
            Directory.CreateDirectory(staging);
            if (OperatingSystem.IsWindows()) await ZipFile.ExtractToDirectoryAsync(download, staging);
            else
            {
                await using var gzip = new GZipStream(download, CompressionMode.Decompress);
                await TarFile.ExtractToDirectoryAsync(gzip, staging, overwriteFiles: false);
            }
            Directory.Move(Path.Combine(staging, name), home);
            Directory.Delete(staging, recursive: true);
        }
        var bin = OperatingSystem.IsWindows() ? home : Path.Combine(home, "bin");
        Environment.SetEnvironmentVariable("PATH", bin + Path.PathSeparator + Environment.GetEnvironmentVariable("PATH"));
    }

    private static async Task<string?> Major()
    {
        try
        {
            var result = await CliWrap.Cli.Wrap(OperatingSystem.IsWindows() ? "node.exe" : "node").WithArguments("--version")
                .WithValidation(CliWrap.CommandResultValidation.None).ExecuteBufferedAsync();
            return result.ExitCode == 0 ? result.StandardOutput.Trim().Split('.')[0] : null;
        }
        catch (System.ComponentModel.Win32Exception) { return null; }
    }
}
