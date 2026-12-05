using System.Security.Cryptography;
using System.Text.Encodings.Web;
using System.Text.Json;
using Cake.Core;
using FilePath = Cake.Core.IO.FilePath;
using CliWrap;
using CliWrap.Buffered;

/// Shared steps of the maintainer-only native/managed helper builders. Consumers never run these:
/// the package ships the prebuilt helpers and their provenance.
public static class NativeBuild
{
    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true, Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    public static string NativeRoot(BuildContext context) => Path.Combine(context.RepoRoot, "skills", "ghidra-coordinator", "runtime", "native");
    public static string ManagedRoot(BuildContext context) => Path.Combine(context.RepoRoot, "skills", "ghidra-coordinator", "runtime", "managed");

    /// A required path argument (`--name=value`), absolute against the Cake working directory.
    public static string RequiredPath(BuildContext context, string name) =>
        OptionalPath(context, name) ?? throw new ArgumentException($"--{name} is required.");

    public static string? OptionalPath(BuildContext context, string name) =>
        context.Arguments.GetArgument(name) is { Length: > 0 } value ? new FilePath(value).MakeAbsolute(context.Environment).FullPath.Replace('/', Path.DirectorySeparatorChar) : null;

    /// The executable to run: an explicit `--name` path, otherwise the given default.
    public static string Tool(BuildContext context, string name, string fallback) => OptionalPath(context, name) ?? fallback;

    public static string Sha256(byte[] bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));
    public static string Sha256(string path) => Sha256(File.ReadAllBytes(path));

    /// Hashes of named files under a directory, keyed by their relative name, recording what a build consumed.
    public static Dictionary<string, string> Inputs(string root, IEnumerable<string> names) =>
        names.ToDictionary(name => name, name => Sha256(Path.Combine(root, name)));

    public static void CopyInputs(string source, string destination, IEnumerable<string> names)
    {
        foreach (var name in names)
        {
            var target = Path.Combine(destination, name);
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            File.Copy(Path.Combine(source, name), target);
        }
    }

    /// Runs a tool, streaming its output.
    public static async Task Run(string executable, IEnumerable<string> arguments, string workingDirectory, IReadOnlyDictionary<string, string?>? environment = null)
    {
        var command = Cli.Wrap(executable).WithArguments(arguments).WithWorkingDirectory(workingDirectory)
            .WithStandardOutputPipe(PipeTarget.ToDelegate(Console.WriteLine))
            .WithStandardErrorPipe(PipeTarget.ToDelegate(Console.Error.WriteLine));
        if (environment is not null) command = command.WithEnvironmentVariables(environment);
        await command.ExecuteAsync();
    }

    /// Runs a tool and returns its trimmed standard output, e.g. a version string to record.
    public static async Task<string> Capture(string executable, IEnumerable<string> arguments, string workingDirectory)
    {
        var result = await Cli.Wrap(executable).WithArguments(arguments).WithWorkingDirectory(workingDirectory).ExecuteBufferedAsync();
        return result.StandardOutput.Trim();
    }

    public static string FirstLine(string text) => text.Split('\n')[0].TrimEnd('\r');

    /// A temporary build directory removed afterwards; source paths inside it are mapped away by the builds.
    public static async Task InTemporaryDirectory(string prefix, Func<string, Task> build)
    {
        var directory = Directory.CreateTempSubdirectory(prefix).FullName;
        try { await build(directory); }
        finally { Directory.Delete(directory, recursive: true); }
    }

    public static void WriteFile(string path, byte[] bytes, bool executable = false)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllBytes(path, bytes);
        if (executable && !OperatingSystem.IsWindows())
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute
                | UnixFileMode.GroupRead | UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherExecute);
    }

    public static string ToJson(object value) => JsonSerializer.Serialize(value, Json);

    /// Writes a provenance document (two-space indented JSON, trailing newline) recording what was built.
    public static void WriteProvenance(string path, object value)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, ToJson(value).Replace("\r\n", "\n") + "\n");
    }
}
