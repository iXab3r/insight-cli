using Cake.Frosting;

[TaskName("PackageTest")]
[TaskDescription("Install the packed tarball offline into isolated project and global prefixes and exercise it.")]
[IsDependentOn(typeof(PackTask))]
public sealed class PackageTestTask : AsyncFrostingTask<BuildContext>
{
    public override Task RunAsync(BuildContext context) => Execute(context);

    public static Task Execute(BuildContext context) => PackageCheck.Run(context, context.Packed!);
}
