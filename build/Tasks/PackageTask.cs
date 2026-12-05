using Cake.Frosting;

[TaskName("Package")]
[TaskDescription("Pack the CLI and check an isolated install of the package.")]
[IsDependentOn(typeof(TestTask))]
public sealed class PackageTask : AsyncFrostingTask<BuildContext>
{
    public override async Task RunAsync(BuildContext context)
    {
        await context.Npm("run", "cache:factory");
        await context.Npm("run", "test:package");
    }
}
