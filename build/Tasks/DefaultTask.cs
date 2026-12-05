using Cake.Frosting;

[TaskName("Default")]
[TaskDescription("Build and run the offline tests.")]
[IsDependentOn(typeof(TestTask))]
public sealed class DefaultTask : FrostingTask<BuildContext>
{
}
