using Cake.Frosting;

await NodeRuntime.Ensure(BuildContext.FindRepoRoot());

return new CakeHost()
    .UseContext<BuildContext>()
    .Run(args);
