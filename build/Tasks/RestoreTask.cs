using Cake.Frosting;

[TaskName("Restore")]
[TaskDescription("Install the locked npm dependencies.")]
public sealed class RestoreTask : AsyncFrostingTask<BuildContext>
{
    public override Task RunAsync(BuildContext context) => context.Npm("ci", "--ignore-scripts", "--no-audit", "--no-fund");
}
