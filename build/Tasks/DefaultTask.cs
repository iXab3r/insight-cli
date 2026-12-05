using Cake.Frosting;

[TaskName("Default")]
[TaskDescription("Compile.")]
[IsDependentOn(typeof(CompileTask))]
public sealed class DefaultTask : FrostingTask<BuildContext>
{
}
