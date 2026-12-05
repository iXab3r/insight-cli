using Cake.Frosting;

[TaskName("Package")]
[TaskDescription("Offline tests, the packed tarball and its isolated install check.")]
[IsDependentOn(typeof(TestTask))]
[IsDependentOn(typeof(PackageTestTask))]
public sealed class PackageTask : FrostingTask<BuildContext>
{
}
