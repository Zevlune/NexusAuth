using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;
using NexusAuth.Extension;
using Xunit;

namespace NexusAuth.Workbench.Api.IntegrationTests;

public sealed class NexusAuthBrowserRequestValidatorTests
{
    private const string Origin = "https://workbench.example.test";

    [Theory]
    [InlineData("https://workbench.example.test", true)]
    [InlineData("https://workbench.example.test:443", true)]
    [InlineData("https://dashboard.example.test", true)]
    [InlineData("https://evil.example.test", false)]
    [InlineData("https://evil.test", false)]
    [InlineData("null", false)]
    [InlineData("https://workbench.example.test/path", false)]
    public void Cookie_writes_require_an_allowed_origin(string origin, bool expected)
    {
        var validator = CreateValidator();
        var context = CreateContext(HttpMethods.Post, authenticated: true);
        context.Request.Headers.Origin = origin;

        Assert.Equal(expected, validator.IsAllowed(context));
    }

    [Fact]
    public void Referer_is_used_when_origin_is_absent_and_missing_proof_is_rejected()
    {
        var validator = CreateValidator();
        var withReferer = CreateContext(HttpMethods.Post, authenticated: true);
        withReferer.Request.Headers.Referer = Origin + "/clients/1?tab=credentials";

        Assert.True(validator.IsAllowed(withReferer));
        Assert.False(validator.IsAllowed(
            CreateContext(HttpMethods.Post, authenticated: true)));
    }

    [Fact]
    public void Configured_allowed_origins_accept_additional_browser_frontends()
    {
        var validator = CreateValidator("https://admin-console.example.test/");
        var context = CreateContext(HttpMethods.Put, authenticated: true);
        context.Request.Headers.Origin = "https://admin-console.example.test";

        Assert.True(validator.IsAllowed(context));
    }

    [Fact]
    public void Only_an_authenticated_bearer_principal_gets_the_bearer_exemption()
    {
        var validator = CreateValidator();

        var headerOnly = CreateContext(HttpMethods.Post, authenticated: true);
        headerOnly.Request.Headers.Authorization = "Bearer fictional-token";
        headerOnly.Request.Headers.Origin = "https://evil.example.test";
        Assert.False(validator.IsAllowed(headerOnly));

        var bearer = CreateContext(
            HttpMethods.Post,
            authenticated: true,
            authenticationType: "Bearer");
        bearer.Request.Headers.Origin = "https://evil.example.test";
        Assert.True(validator.IsAllowed(bearer));

        Assert.True(validator.IsAllowed(
            CreateContext(HttpMethods.Get, authenticated: true)));
        Assert.True(validator.IsAllowed(
            CreateContext(HttpMethods.Post, authenticated: false)));
    }

    private static NexusAuthBrowserRequestValidator CreateValidator(
        params string[] allowedOrigins)
    {
        var options = new NexusAuthClientOptions
        {
            PostLogoutRedirectUri = "https://dashboard.example.test/",
            BrowserRequests = new NexusAuthBrowserRequestOptions
            {
                AllowedOrigins = allowedOrigins,
            },
        };
        return new NexusAuthBrowserRequestValidator(
            new StaticOptionsMonitor<NexusAuthClientOptions>(options),
            new NexusAuthClientSetup());
    }

    private static DefaultHttpContext CreateContext(
        string method,
        bool authenticated,
        string authenticationType = "NexusAuth.Cookie")
    {
        var context = new DefaultHttpContext();
        context.Request.Method = method;
        context.Request.Scheme = "https";
        context.Request.Host = new HostString("workbench.example.test");
        if (authenticated)
        {
            context.User = new ClaimsPrincipal(new ClaimsIdentity(
                [new Claim(ClaimTypes.NameIdentifier, Guid.NewGuid().ToString())],
                authenticationType));
        }

        return context;
    }

    private sealed class StaticOptionsMonitor<T>(T value) : IOptionsMonitor<T>
    {
        public T CurrentValue { get; } = value;

        public T Get(string? name) => CurrentValue;

        public IDisposable OnChange(Action<T, string?> listener) => NoopDisposable.Instance;
    }

    private sealed class NoopDisposable : IDisposable
    {
        public static NoopDisposable Instance { get; } = new();

        public void Dispose()
        {
        }
    }
}
