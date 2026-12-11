extern alias BffClientSecret;
extern alias BffPrivateKeyJwt;

using System.Globalization;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Demo.Bff.Tests;

internal interface IBffApplication : IDisposable
{
    OidcTestProvider Provider { get; }

    IServiceProvider Services { get; }

    HttpClient CreateClient();

    HttpClient CreateClientWithoutCookies();
}

internal abstract class BffApplicationFactory<TProgram> : WebApplicationFactory<TProgram>, IBffApplication
    where TProgram : class
{
    private readonly BffVariant variant;
    private readonly int flowStateCapacity;
    private readonly TimeSpan flowStateLifetime;
    private readonly TimeProvider? timeProvider;

    protected BffApplicationFactory(
        BffVariant variant,
        int flowStateCapacity = 10_000,
        TimeSpan? flowStateLifetime = null,
        TimeProvider? timeProvider = null)
    {
        this.variant = variant;
        this.flowStateCapacity = flowStateCapacity;
        this.flowStateLifetime = flowStateLifetime ?? TimeSpan.FromMinutes(10);
        this.timeProvider = timeProvider;

        var clientId = variant == BffVariant.PrivateKeyJwt
            ? OidcTestProvider.PrivateKeyClientId
            : OidcTestProvider.ClientSecretClientId;
        RSAParameters? clientAssertionPublicKey = null;
        var clientAssertionPrivateKeyPem = string.Empty;

        if (variant == BffVariant.PrivateKeyJwt)
        {
            using var clientAssertionKey = RSA.Create(2048);
            clientAssertionPublicKey = clientAssertionKey.ExportParameters(includePrivateParameters: false);
            clientAssertionPrivateKeyPem = clientAssertionKey.ExportPkcs8PrivateKeyPem();
        }

        Provider = new OidcTestProvider(variant, clientId, clientAssertionPublicKey);
        ClientAssertionPrivateKeyPem = clientAssertionPrivateKeyPem;
    }

    public OidcTestProvider Provider { get; }

    private string ClientAssertionPrivateKeyPem { get; }

    HttpClient IBffApplication.CreateClient() => CreateClient(handleCookies: true);

    HttpClient IBffApplication.CreateClientWithoutCookies() => CreateClient(handleCookies: false);

    private HttpClient CreateClient(bool handleCookies) =>
        CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("http://localhost"),
            AllowAutoRedirect = false,
            HandleCookies = handleCookies,
        });

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder
            .UseEnvironment("Testing")
            .UseSetting("NexusAuth:Authority", OidcTestProvider.Authority)
            .UseSetting("Jwt:Issuer", OidcTestProvider.Authority)
            .UseSetting("Jwt:Audience", OidcTestProvider.Audience)
            .UseSetting("Session:CookieName", variant == BffVariant.PrivateKeyJwt
                ? ".Demo.Bff.Tests.PrivateKeyJwt"
                : ".Demo.Bff.Tests.ClientSecret")
            .UseSetting("Session:CookieLifetimeMinutes", "10")
            .UseSetting("MachineApi:RequiredScope", OidcTestProvider.Audience)
            .UseSetting("MachineApi:AllowedClientIds:0", "demo-cc")
            .UseSetting("MachineApi:AllowedClientIds:1", "demo-cert")
            .UseSetting("MachineApi:AllowedClientIds:2", "demo-device")
            .ConfigureAppConfiguration((_, configuration) =>
            {
                configuration.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["Logging:LogLevel:Default"] = "Warning",
                    ["AllowedHosts"] = "*",
                    ["Frontend:BaseUrl"] = variant == BffVariant.PrivateKeyJwt
                        ? "http://localhost:5200"
                        : "http://localhost:5300",
                    ["Session:CookieName"] = variant == BffVariant.PrivateKeyJwt
                        ? ".Demo.Bff.Tests.PrivateKeyJwt"
                        : ".Demo.Bff.Tests.ClientSecret",
                    ["Session:CookieLifetimeMinutes"] = "10",
                    ["FlowState:Capacity"] = flowStateCapacity.ToString(CultureInfo.InvariantCulture),
                    ["FlowState:Lifetime"] = flowStateLifetime.ToString("c", CultureInfo.InvariantCulture),
                    ["NexusAuth:Authority"] = OidcTestProvider.Authority,
                    ["NexusAuth:ClientId"] = Provider.ClientId,
                    ["NexusAuth:ClientSecret"] = OidcTestProvider.ClientSecret,
                    ["NexusAuth:TokenEndpointAuthMethod"] = variant == BffVariant.PrivateKeyJwt
                        ? "private_key_jwt"
                        : "client_secret_basic",
                    ["NexusAuth:ClientAssertionPrivateKeyPem"] = ClientAssertionPrivateKeyPem,
                    ["NexusAuth:ClientAssertionSigningAlg"] = OidcTestProvider.ClientAssertionSigningAlgorithm,
                    ["NexusAuth:ClientAssertionSigningKid"] = OidcTestProvider.ClientAssertionSigningKeyId,
                    ["NexusAuth:RedirectUri"] = variant == BffVariant.PrivateKeyJwt
                        ? "http://localhost:5201/signin-oidc"
                        : "http://localhost:5301/signin-oidc",
                    ["NexusAuth:PostLogoutRedirectUri"] = variant == BffVariant.PrivateKeyJwt
                        ? "http://localhost:5200/"
                        : "http://localhost:5300/",
                    ["NexusAuth:Scope"] = "openid profile email phone offline_access demo-bff-api",
                    ["Jwt:Issuer"] = OidcTestProvider.Authority,
                    ["Jwt:Audience"] = OidcTestProvider.Audience,
                    ["MachineApi:RequiredScope"] = OidcTestProvider.Audience,
                    ["MachineApi:AllowedClientIds:0"] = "demo-cc",
                    ["MachineApi:AllowedClientIds:1"] = "demo-cert",
                    ["MachineApi:AllowedClientIds:2"] = "demo-device",
                });
            })
            .ConfigureTestServices(services =>
            {
                if (timeProvider is not null)
                {
                    services.RemoveAll<TimeProvider>();
                    services.AddSingleton(timeProvider);
                }

                services.ConfigureHttpClientDefaults(httpClient =>
                    httpClient.ConfigurePrimaryHttpMessageHandler(() => Provider));
                services.PostConfigure<JwtBearerOptions>(
                    JwtBearerDefaults.AuthenticationScheme,
                    options => options.BackchannelHttpHandler = Provider);
            });
    }
}

internal sealed class PrivateKeyJwtBffApplicationFactory
    : BffApplicationFactory<BffPrivateKeyJwt::Program>
{
    public PrivateKeyJwtBffApplicationFactory(
        int flowStateCapacity = 10_000,
        TimeSpan? flowStateLifetime = null,
        TimeProvider? timeProvider = null)
        : base(BffVariant.PrivateKeyJwt, flowStateCapacity, flowStateLifetime, timeProvider)
    {
    }
}

internal sealed class ClientSecretBffApplicationFactory
    : BffApplicationFactory<BffClientSecret::Program>
{
    public ClientSecretBffApplicationFactory(
        int flowStateCapacity = 10_000,
        TimeSpan? flowStateLifetime = null,
        TimeProvider? timeProvider = null)
        : base(BffVariant.ClientSecretBasic, flowStateCapacity, flowStateLifetime, timeProvider)
    {
    }
}

internal sealed class ManualTimeProvider(DateTimeOffset initialUtcNow) : TimeProvider
{
    private DateTimeOffset utcNow = initialUtcNow;

    public override DateTimeOffset GetUtcNow() => utcNow;

    public void Advance(TimeSpan duration) => utcNow += duration;

    public override ITimer CreateTimer(
        TimerCallback callback,
        object? state,
        TimeSpan dueTime,
        TimeSpan period) =>
        new NoopTimer();

    private sealed class NoopTimer : ITimer
    {
        public bool Change(TimeSpan dueTime, TimeSpan period) => true;

        public void Dispose()
        {
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}
