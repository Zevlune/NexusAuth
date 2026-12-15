using Microsoft.AspNetCore.Hosting;

namespace NexusAuth.Workbench.Api.IntegrationTests;

internal static class TestWebHostBuilderExtensions
{
    // These hosts need a valid setting at startup but must not use a developer database.
    internal static IWebHostBuilder UseTestDatabasePlaceholder(this IWebHostBuilder builder) =>
        builder.UseSetting(
            "ConnectionStrings:Default",
            "Host=127.0.0.1;Port=1;Database=workbench_tests;Username=test;Password=test;Timeout=1");
}
