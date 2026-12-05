using System.Text;
using Cake.Core;
using Cake.Frosting;
using CliWrap;

public sealed class BuildContext : FrostingContext
{
    public string RepoRoot { get; }
    /// The CLI workspace (`@eyeauras/insight-cli`).
    public string PackageRoot { get; }
    /// Packed tarballs (`artifacts/`).
    public string ArtifactsDirectory { get; }
    /// verify, dry-run, stage or verify-registry (`--release-mode`).
    public string ReleaseMode { get; }
    /// `--package-version` for the Version task.
    public string? PackageVersion { get; }
    /// Applied to every command; a null value removes the variable. The release replaces it with a clean environment.
    public Dictionary<string, string?> CommandEnvironment { get; set; } = NewEnvironment();

    /// Environment variable names are case-insensitive on Windows.
    public static Dictionary<string, string?> NewEnvironment() =>
        new(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
    /// The `npm pack --json` entry of the tarball packed in this run.
    public PackedArchive? Packed { get; set; }

    public BuildContext(ICakeContext context) : base(context)
    {
        RepoRoot = FindRepoRoot();
        PackageRoot = Path.Combine(RepoRoot, "skills", "ghidra-coordinator");
        ArtifactsDirectory = Path.Combine(RepoRoot, "artifacts");
        ReleaseMode = context.Arguments.GetArgument("release-mode") ?? System.Environment.GetEnvironmentVariable("RELEASE_MODE") ?? "verify";
        PackageVersion = context.Arguments.GetArgument("package-version");
    }

    public static string FindRepoRoot()
    {
        foreach (var start in new[] { Directory.GetCurrentDirectory(), AppContext.BaseDirectory })
            for (var directory = new DirectoryInfo(start); directory is not null; directory = directory.Parent)
                if (File.Exists(Path.Combine(directory.FullName, "build.csproj")))
                    return directory.FullName;
        throw new DirectoryNotFoundException("Run the build from the insight-cli repository.");
    }

    /// Runs a command (in the repository root unless given), streaming its output.
    public async Task Run(string executable, IEnumerable<string> arguments, string? workingDirectory = null,
        IReadOnlyDictionary<string, string?>? environment = null)
    {
        await Command(executable, arguments, workingDirectory, environment)
            .WithStandardOutputPipe(PipeTarget.ToDelegate(Console.WriteLine))
            .WithStandardErrorPipe(PipeTarget.ToDelegate(Console.Error.WriteLine))
            .ExecuteAsync();
    }

    /// Runs a command and returns its standard output; standard error streams through.
    public async Task<string> Capture(string executable, IEnumerable<string> arguments, string? workingDirectory = null,
        IReadOnlyDictionary<string, string?>? environment = null)
    {
        var output = new StringBuilder();
        await Command(executable, arguments, workingDirectory, environment)
            .WithStandardOutputPipe(PipeTarget.ToStringBuilder(output))
            .WithStandardErrorPipe(PipeTarget.ToDelegate(Console.Error.WriteLine))
            .ExecuteAsync();
        return output.ToString().Trim();
    }

    public Task Npm(params string[] arguments) => Run("npm", arguments);

    private Command Command(string executable, IEnumerable<string> arguments, string? workingDirectory,
        IReadOnlyDictionary<string, string?>? environment)
    {
        var variables = new Dictionary<string, string?>(CommandEnvironment, CommandEnvironment.Comparer);
        foreach (var (key, value) in environment ?? new Dictionary<string, string?>()) variables[key] = value;
        var (file, prefix) = Resolve(executable, variables);
        return Cli.Wrap(file).WithArguments(prefix.Concat(arguments)).WithWorkingDirectory(workingDirectory ?? RepoRoot)
            .WithEnvironmentVariables(variables);
    }

    /// On Windows npm is a .cmd shim; run its CLI with Node instead, so arguments never pass through cmd.exe.
    private static (string File, string[] Prefix) Resolve(string executable, IReadOnlyDictionary<string, string?> environment)
    {
        if (!OperatingSystem.IsWindows() || Path.IsPathRooted(executable)) return (executable, []);
        var path = environment.TryGetValue("PATH", out var value) && value is not null ? value : System.Environment.GetEnvironmentVariable("PATH") ?? "";
        var directories = path.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries).Select(directory => directory.Trim()).ToArray();
        string Find(string name) => directories.Select(directory => Path.Combine(directory, name)).FirstOrDefault(File.Exists) ?? name;
        if (executable is not "npm") return (Find(executable + ".exe"), []);
        var shim = directories.FirstOrDefault(directory => File.Exists(Path.Combine(directory, "npm.cmd")))
            ?? throw new FileNotFoundException("npm was not found on PATH.");
        return (Find("node.exe"), [Path.Combine(shim, "node_modules", "npm", "bin", "npm-cli.js")]);
    }
}
