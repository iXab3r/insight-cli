using Cake.Frosting;

[TaskName("Version")]
[TaskDescription("Set the product version in the package, its lock entry and the skill headings (--package-version=x.y.z).")]
public sealed class VersionTask : FrostingTask<BuildContext>
{
    public override void Run(BuildContext context)
    {
        var (previous, version) = ReleaseVersion.Set(context.RepoRoot, context.PackageVersion);
        Console.WriteLine($"{previous} -> {version}");
    }
}
