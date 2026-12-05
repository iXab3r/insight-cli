using Cake.Frosting;

[TaskName("Build")]
[TaskDescription("Compile the CLI and prepare its package resources.")]
[IsDependentOn(typeof(RestoreTask))]
public sealed class BuildTask : AsyncFrostingTask<BuildContext>
{
    public override Task RunAsync(BuildContext context) => context.Npm("run", "build");
}
