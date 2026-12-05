using Cake.Core;
using Cake.Frosting;
using CliWrap;

public sealed class BuildContext : FrostingContext
{
    public string RepoRoot { get; }
    /// verify, dry-run, stage or verify-registry (`--release-mode`).
    public string ReleaseMode { get; }

    public BuildContext(ICakeContext context) : base(context)
    {
        RepoRoot = FindRepoRoot();
        ReleaseMode = context.Arguments.GetArgument("release-mode") ?? "verify";
    }

    private static string FindRepoRoot()
    {
        foreach (var start in new[] { Directory.GetCurrentDirectory(), AppContext.BaseDirectory })
            for (var directory = new DirectoryInfo(start); directory is not null; directory = directory.Parent)
                if (File.Exists(Path.Combine(directory.FullName, "build.csproj")))
                    return directory.FullName;
        throw new DirectoryNotFoundException("Run the build from the insight-cli repository.");
    }

    /// Runs a command in the repository root with the given environment, streaming its output.
    public async Task Run(string executable, IEnumerable<string> arguments, IReadOnlyDictionary<string, string?>? environment = null)
    {
        var command = Cli.Wrap(Resolve(executable, environment)).WithArguments(arguments).WithWorkingDirectory(RepoRoot)
            .WithStandardOutputPipe(PipeTarget.ToDelegate(Console.WriteLine))
            .WithStandardErrorPipe(PipeTarget.ToDelegate(Console.Error.WriteLine));
        if (environment is not null) command = command.WithEnvironmentVariables(environment);
        await command.ExecuteAsync();
    }

    public Task Npm(params string[] arguments) => Run("npm", arguments);

    private static string Resolve(string executable, IReadOnlyDictionary<string, string?>? environment)
    {
        if (!OperatingSystem.IsWindows() || Path.IsPathRooted(executable)) return executable;
        var name = executable + (executable is "npm" or "npx" ? ".cmd" : ".exe");
        var path = environment?.GetValueOrDefault("PATH") ?? System.Environment.GetEnvironmentVariable("PATH") ?? "";
        return path.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries)
            .Select(directory => Path.Combine(directory.Trim(), name)).FirstOrDefault(File.Exists) ?? name;
    }
}
