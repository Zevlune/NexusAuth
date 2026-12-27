using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;

namespace NexusAuth.Host.IntegrationTests;

public class SyntheticHostWebApplicationFactory : WebApplicationFactory<AppWebModule>
{
    public const string ConnectionString =
        "Host=127.0.0.1;Port=1;Database=nexusauth_test;Username=nexusauth_test;Password=synthetic-test-only;Timeout=1;Pooling=false";

    private readonly string contentRoot;

    public SyntheticHostWebApplicationFactory()
        : this(ConnectionString)
    {
    }

    internal SyntheticHostWebApplicationFactory(string connectionString)
    {
        contentRoot = Directory.CreateTempSubdirectory("nexusauth-host-tests-").FullName;
        WriteSettings("appsettings.json", connectionString);
        WriteSettings("appsettings.Development.json", connectionString);
    }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseContentRoot(contentRoot);
    }

    protected override void Dispose(bool disposing)
    {
        try
        {
            base.Dispose(disposing);
        }
        finally
        {
            if (disposing && Directory.Exists(contentRoot))
                Directory.Delete(contentRoot, recursive: true);
        }
    }

    private void WriteSettings(string fileName, string connectionString)
    {
        var sourcePath = Path.Combine(AppContext.BaseDirectory, fileName);
        var settings = JsonNode.Parse(File.ReadAllText(sourcePath))?.AsObject()
            ?? throw new InvalidOperationException($"Unable to read test settings from {fileName}.");
        var connectionStrings = settings["ConnectionStrings"] as JsonObject ?? new JsonObject();
        connectionStrings["Default"] = connectionString;
        settings["ConnectionStrings"] = connectionStrings;
        // Concurrent test hosts cannot own Serilog's process-wide rolling file logger.
        settings["LuckLogging"] = new JsonObject { ["Enabled"] = false };

        File.WriteAllText(
            Path.Combine(contentRoot, fileName),
            settings.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
    }
}
