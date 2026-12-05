using Cake.Frosting;

[TaskName("Test")]
[TaskDescription("Run the offline tests (npm test builds first).")]
[IsDependentOn(typeof(RestoreTask))]
public sealed class TestTask : AsyncFrostingTask<BuildContext>
{
    public override Task RunAsync(BuildContext context) => context.Npm("test");
}
