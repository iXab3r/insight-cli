using Cake.Frosting;

[TaskName("Pack")]
[TaskDescription("Pack the standalone CLI tarball with its bundled runtime graph into artifacts/.")]
[IsDependentOn(typeof(CacheFactoryTask))]
[IsDependentOn(typeof(BuildTask))]
public sealed class PackTask : AsyncFrostingTask<BuildContext>
{
    public override Task RunAsync(BuildContext context) => Execute(context);

    public static async Task Execute(BuildContext context) => context.Packed = await FactoryBundle.Pack(context, context.ArtifactsDirectory);
}
