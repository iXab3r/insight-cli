using Cake.Frosting;

[TaskName("SyncReadme")]
[TaskDescription("Write the npm README (skills/ghidra-coordinator/README.md) from the root README with GitHub links.")]
public sealed class SyncReadmeTask : FrostingTask<BuildContext>
{
    public override void Run(BuildContext context) => PackageResources.SyncReadme(context);
}
