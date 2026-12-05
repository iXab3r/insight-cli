using Cake.Frosting;

[TaskName("Build")]
[TaskDescription("Compile the CLI and prepare its package resources (npm README, skill references and bundle, build manifest).")]
[IsDependentOn(typeof(RestoreTask))]
public sealed class BuildTask : AsyncFrostingTask<BuildContext>
{
    public override Task RunAsync(BuildContext context) => Execute(context);

    public static async Task Execute(BuildContext context)
    {
        await context.Npm("run", "build");
        await PackageResources.Prepare(context);
    }
}
