using System.Formats.Tar;
using System.IO.Compression;
using Cake.Frosting;
using CliWrap;
using CliWrap.Buffered;
using static NativeBuild;

/// Maintainer-only (Windows host with Visual Studio C++ x64 tools); consumers never need Visual Studio or a compiler.
[TaskName("BuildWindowsRegistry")]
[TaskDescription("Build runtime/native/insight-registry-win-x64.dll from windows-registry.c and the vendored Detours source with MSVC (--output).")]
public sealed class BuildWindowsRegistryTask : AsyncFrostingTask<BuildContext>
{
    private const string DetoursCommit = "e4bfd6b03e50de46b47abfbd1e46b384f0c5f833";
    private const string Dll = "insight-registry-win-x64.dll";

    public override async Task RunAsync(BuildContext context)
    {
        var output = RequiredPath(context, "output");
        var native = NativeRoot(context);
        var source = Path.Combine(native, "windows-registry.c");
        var definition = Path.Combine(native, "windows-registry.def");
        var archive = Path.Combine(native, "sources", "detours-e4bfd6b.tar.gz");
        var environment = await DeveloperEnvironment();
        var path = environment["PATH"]!;
        var cl = Find("cl.exe", path);
        var lib = Find("lib.exe", path);

        var detours = Path.Combine(output, "detours");
        Directory.CreateDirectory(detours);
        await using (var stream = new GZipStream(File.OpenRead(archive), CompressionMode.Decompress))
            await TarFile.ExtractToDirectoryAsync(stream, detours, overwriteFiles: true);
        var detoursSource = Path.Combine(detours, "Detours-" + DetoursCommit, "src");
        string[] names = ["detours", "modules", "disasm", "image", "creatwth", "disolx86", "disolx64", "disolia64", "disolarm", "disolarm64"];

        var directory = Path.Combine(output, "build");
        Directory.CreateDirectory(directory);
        await Run(cl, ["/nologo", "/c", "/O2", "/MT", "/DNDEBUG", "/Zl", "/Gy", "/Brepro", "/I" + detoursSource, .. names.Select(name => Path.Combine(detoursSource, name + ".cpp"))], directory, environment);
        await Run(lib, ["/nologo", "/Brepro", "/OUT:detours.lib", .. names.Select(name => name + ".obj")], directory, environment);
        await Run(cl, ["/nologo", "/LD", "/TP", "/O2", "/MT", "/DNDEBUG", "/Brepro", "/I" + detoursSource, source, "/Fe:" + Dll,
            "/link", "/DYNAMICBASE", "/NXCOMPAT", "/OPT:REF", "/OPT:ICF", "/Brepro", "detours.lib", "advapi32.lib", "/DEF:" + definition], directory, environment);
        var bytes = File.ReadAllBytes(Path.Combine(directory, Dll));
        WriteFile(Path.Combine(output, Dll), bytes);

        // cl.exe prints its version banner on standard error.
        var banner = await Cli.Wrap(cl).WithEnvironmentVariables(environment).WithWorkingDirectory(directory).WithValidation(CommandResultValidation.None).ExecuteBufferedAsync();
        WriteProvenance(Path.Combine(output, "registry-provenance.json"), new
        {
            schema = 1,
            sourceSha256 = Sha256(source),
            definitionSha256 = Sha256(definition),
            sha256 = Sha256(bytes),
            size = bytes.Length,
            compiler = FirstLine(banner.StandardError.Trim()),
            flags = "/LD /TP /O2 /MT /DNDEBUG /DYNAMICBASE /NXCOMPAT /OPT:REF /OPT:ICF /Brepro",
            detoursCommit = DetoursCommit,
            detoursSha256 = Sha256(archive),
        });
        Console.WriteLine("INSIGHT_REGISTRY_SHIM=" + Path.Combine(output, Dll));
    }

    /// The x64 MSVC developer environment of the latest Visual Studio with the C++ x64 tools.
    private static async Task<Dictionary<string, string?>> DeveloperEnvironment()
    {
        var vswhere = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "Microsoft Visual Studio", "Installer", "vswhere.exe");
        var installation = (await Cli.Wrap(vswhere).WithArguments(["-latest", "-products", "*", "-requires", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property", "installationPath"])
            .ExecuteBufferedAsync()).StandardOutput.Trim();
        var devCmd = Path.Combine(installation, "Common7", "Tools", "VsDevCmd.bat");
        var result = await Cli.Wrap("cmd.exe").WithArguments($"/d /s /c \"\"{devCmd}\" -arch=x64 -host_arch=x64 -no_logo && set\"").ExecuteBufferedAsync();
        return result.StandardOutput.Split('\n').Select(line => line.TrimEnd('\r')).Where(line => line.IndexOf('=') > 0)
            .Select(line => line.Split('=', 2)).ToDictionary(pair => pair[0], pair => (string?)pair[1], StringComparer.OrdinalIgnoreCase);
    }

    private static string Find(string name, string path) =>
        path.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries).Select(directory => Path.Combine(directory.Trim(), name)).First(File.Exists);
}
