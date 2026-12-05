using Cake.Frosting;

/// <summary>
/// CI stage 2: pack Compile's package tree (`output/package`) with its locked runtime graph into `output/release`.
/// Run Compile first (locally) or unpack its package.zip artifact there (CI).
/// </summary>
[TaskName("PrepareRelease")]
[TaskDescription("Pack Compile's output/package into the npm tarball in output/release.")]
public sealed class PrepareReleaseTask : AsyncFrostingTask<BuildContext>
{
    public override async Task RunAsync(BuildContext context)
    {
        if (Directory.Exists(context.ReleaseOutput)) Directory.Delete(context.ReleaseOutput, recursive: true);
        await FactoryBundle.Pack(context, context.PackageOutput, context.ReleaseOutput);
        Console.WriteLine("##teamcity[publishArtifacts 'output/release/*.tgz']");
    }
}
