using Cake.Frosting;

[TaskName("Test")]
[TaskDescription("Run the offline tests.")]
[IsDependentOn(typeof(BuildTask))]
public sealed class TestTask : AsyncFrostingTask<BuildContext>
{
    public override Task RunAsync(BuildContext context) => Execute(context);

    public static Task Execute(BuildContext context) => context.Npm("run", "test:node");
}
