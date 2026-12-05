using Cake.Frosting;

/// <summary>
/// CI stage 3: stage PrepareRelease's tarball (`output/release/*.tgz`) on npm with NPM_TOKEN. The owner approves the
/// stage on npm with 2FA; that approval publishes the version.
/// </summary>
[TaskName("Publish")]
[TaskDescription("Stage output/release/*.tgz on npm (NPM_TOKEN); the owner approves it on npm.")]
public sealed class PublishTask : AsyncFrostingTask<BuildContext>
{
    public override async Task RunAsync(BuildContext context)
    {
        var tarball = Directory.GetFiles(context.ReleaseOutput, "*.tgz").Single();
        var token = Environment.GetEnvironmentVariable("NPM_TOKEN");
        if (string.IsNullOrEmpty(token)) throw new InvalidOperationException("Publish needs NPM_TOKEN.");
        var config = Path.GetTempFileName();
        try
        {
            File.WriteAllText(config, "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n");
            context.CommandEnvironment["NPM_CONFIG_USERCONFIG"] = config;
            context.CommandEnvironment["NPM_TOKEN"] = token;
            await context.Run("npm", ["stage", "publish", tarball, "--access", "public", "--tag", "latest", "--ignore-scripts",
                "--registry", "https://registry.npmjs.org/"]);
        }
        finally
        {
            File.Delete(config);
        }
    }
}
