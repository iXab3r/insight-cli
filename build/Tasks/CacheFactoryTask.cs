using Cake.Frosting;

[TaskName("CacheFactory")]
[TaskDescription("Put the locked keyring archives of the other platforms into the npm cache (network) for offline packing.")]
[IsDependentOn(typeof(RestoreTask))]
public sealed class CacheFactoryTask : AsyncFrostingTask<BuildContext>
{
    public override Task RunAsync(BuildContext context) => Execute(context);

    public static Task Execute(BuildContext context) => FactoryBundle.Cache(context);
}
