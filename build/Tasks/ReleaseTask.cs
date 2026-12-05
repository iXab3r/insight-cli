using Cake.Frosting;

/// CI entry for verification and npm release. It runs the build steps itself, inside the clean release environment.
[TaskName("Release")]
[TaskDescription("Verify the package or stage an npm release (--release-mode verify|dry-run|stage|verify-registry).")]
public sealed class ReleaseTask : AsyncFrostingTask<BuildContext>
{
    public override Task RunAsync(BuildContext context) => Release.Run(context);
}
