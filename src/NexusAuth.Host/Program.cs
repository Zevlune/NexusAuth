using Luck.AutoDependencyInjection;
using Luck.Logging.Serilog;
using Microsoft.Extensions.Configuration;
using NexusAuth.Host;
using NexusAuth.Host.Controllers;
using NexusAuth.Host.Swagger;
using NexusAuth.Application.Services.Email;

var builder = WebApplication.CreateBuilder(args);
var listenUrls = builder.Configuration["urls"];
var appSettingsConfiguration = new ConfigurationBuilder()
    .SetFileProvider(builder.Environment.ContentRootFileProvider)
    .AddJsonFile("appsettings.json", optional: true)
    .AddJsonFile($"appsettings.{builder.Environment.EnvironmentName}.json", optional: true)
    .Build();
builder.Configuration.Sources.Clear();
builder.Configuration.AddConfiguration(appSettingsConfiguration);
// Only database and signing configuration are overridden from the environment; other settings
// continue to come from the explicitly selected appsettings files.
var secretOverrides = new Dictionary<string, string?>();
foreach (var (variable, key) in new[]
{
    ("ConnectionStrings__Default", "ConnectionStrings:Default"),
    ("Jwt__SigningPassword", "Jwt:SigningPassword"),
    ("Jwt__SigningPath", "Jwt:SigningPath")
})
{
    var value = Environment.GetEnvironmentVariable(variable);
    if (value is not null)
        secretOverrides[key] = value;
}
builder.Configuration.AddInMemoryCollection(secretOverrides);
if (!string.IsNullOrWhiteSpace(listenUrls))
    builder.WebHost.UseUrls(listenUrls);
var useLuckLogging = appSettingsConfiguration.GetValue("LuckLogging:Enabled", true);
if (useLuckLogging)
    builder.AddLuckSerilog();

try
{
    builder.Services.AddControllers().ConfigureApplicationPartManager(manager =>
        manager.FeatureProviders.Add(new ScimControllerFeatureProvider(builder.Configuration)));
    builder.Services.AddRazorPages();
    builder.Services.AddHttpContextAccessor();
    builder.Services.Configure<BootstrapAdminOptions>(appSettingsConfiguration.GetSection("BootstrapAdmin"));
    builder.Services.AddNexusAuthEmail(appSettingsConfiguration);
    builder.Services.Configure<Microsoft.AspNetCore.Builder.ForwardedHeadersOptions>(
        options => NexusAuth.Host.Authentication.ClientIpConfiguration.Configure(options, builder.Configuration));
    builder.Services.AddApplication<AppWebModule>();
    builder.Services.AddNexusAuthSwagger();

    var app = builder.Build();

    app.UseForwardedHeaders();

    app.UseStaticFiles();
    app.InitializeApplication();
    app.UseLuckRequestLogContext();
    app.UseNexusAuthSwagger();
    app.MapControllers();
    app.MapRazorPages();

    app.Run();
}
catch (Exception exception) when (useLuckLogging)
{
    LoggingExtensions.LogStartupFailure(exception);
    throw;
}
finally
{
    if (useLuckLogging)
        LoggingExtensions.CloseAndFlush();
}
