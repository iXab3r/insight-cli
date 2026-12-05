using System.Diagnostics;
using System.Text.Json;
using System.Text.RegularExpressions;
using CliWrap;
using EyeAuras.Automation;
using NUnit.Framework;
using Reqnroll;

namespace Insight.Acceptance;

[Binding]
public sealed class IntegrationSteps(ScenarioContext context)
{
    private AutomationScenario scenario = null!;
    private AutomationCommandResult result = null!;
    private readonly Stopwatch elapsed = new();
    private string commandName = "not-started";
    private static string Root => Required("INSIGHT_REPOSITORY_ROOT");
    private static string Node => Required("INSIGHT_NODE");

    [BeforeScenario("technical")]
    public async Task Start()
    {
        scenario = (await AutomationRun.ConnectAsync()).CreateScenario();
        elapsed.Start();
    }

    [Given("the current insight-cli distribution has been built")]
    public void DistributionExists()
    {
        Assert.That(File.Exists(Path.Combine(Root, "skills/ghidra-coordinator/dist/src/bin.js")),
            Is.True, "Run npm run build before acceptance.");
    }

    [When("the isolated package integration check runs")]
    public Task Package() => Execute("package", ["scripts/test-package.mjs"], TimeSpan.FromMinutes(5));

    [When("the offline CLI integration checks run")]
    public Task CliIntegration() => Execute("offline-cli",
        ["--test", "--test-reporter=tap", "skills/ghidra-coordinator/dist/tests/research-cli.test.js"], TimeSpan.FromMinutes(5));

    [Then("the package interface check succeeds")]
    public void PackagePassed()
    {
        Passed();
        Assert.That(result.StandardOutput, Does.Contain("Packed isolated install:").And.Contain("PASS"));
    }

    [Then("all selected CLI integration checks pass")]
    public void CliPassed()
    {
        Passed();
        var match = Regex.Match(result.StandardOutput, @"^# pass (\d+)\s*$", RegexOptions.Multiline);
        Assert.That(match.Success && int.Parse(match.Groups[1].Value) > 0, Is.True,
            "A successful exit without executed integration tests is not acceptance.");
        Assert.That(result.StandardOutput, Does.Match(@"(?m)^# fail 0\s*$"));
    }

    private void Passed() => Assert.That(result.ExitCode, Is.Zero,
        $"{commandName} failed. See {result.StandardOutputPath} and {result.StandardErrorPath}.");

    private async Task Execute(string name, string[] arguments, TimeSpan timeout)
    {
        commandName = name;
        var clock = Stopwatch.StartNew();
        result = await scenario.ExecuteAsync(Cli.Wrap(Node).WithArguments(arguments).WithWorkingDirectory(Root), timeout);
        await File.WriteAllTextAsync(Path.Combine(scenario.ArtifactDirectory, "command-timing.json"),
            JsonSerializer.Serialize(new { name, elapsedSeconds = clock.Elapsed.TotalSeconds, result.ExitCode }));
    }

    private static string Required(string name) => Environment.GetEnvironmentVariable(name)
        is { Length: > 0 } value ? value : throw new InvalidOperationException($"Missing {name}.");

    [AfterScenario("technical")]
    public async Task Finish()
    {
        if (scenario is null) return;
        try { await scenario.FinishAsync(context.TestError); }
        finally
        {
            await File.WriteAllTextAsync(Path.Combine(scenario.ArtifactDirectory, "timing.json"),
                JsonSerializer.Serialize(new
                {
                    scenario = context.ScenarioInfo.Title,
                    elapsedSeconds = elapsed.Elapsed.TotalSeconds,
                    failed = context.TestError is not null,
                    measurement = "scenario wall time including cleanup; not a parallel-speedup benchmark"
                }));
        }
    }
}
