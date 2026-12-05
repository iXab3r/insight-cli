using Cake.Frosting;

/// <summary>
/// CI stage 1: build the CLI, run the tests, and lay out the package tree (`output/package`) that PrepareRelease packs.
/// </summary>
[TaskName("Compile")]
[TaskDescription("Build the CLI, run the tests and prepare the package tree in output/package.")]
[IsDependentOn(typeof(TestTask))]
public sealed class CompileTask : FrostingTask<BuildContext>
{
    public override void Run(BuildContext context)
    {
        if (Directory.Exists(context.PackageOutput)) Directory.Delete(context.PackageOutput, recursive: true);
        var manifest = Json.ReadObject(Path.Combine(context.PackageRoot, "package.json"));
        foreach (var file in manifest["files"]!.AsArray().Select(node => node!.GetValue<string>()).Prepend("package.json"))
            Copy(Path.Combine(context.PackageRoot, file), Path.Combine(context.PackageOutput, file));
        Console.WriteLine("##teamcity[publishArtifacts 'output/package => package.zip']");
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
}
