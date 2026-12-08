using System.Net;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using NexusAuth.Application.Services.LoginAudits;
using NexusAuth.Application.Users;
using NexusAuth.Domain.AggregateRoots.Users;
using NexusAuth.Host.Authentication;
using Xunit;
using Proxy = NexusAuth.Host.IntegrationTests.PasskeyManagementTests.RecordingProxy;

namespace NexusAuth.Host.IntegrationTests;

public sealed class LoginAuditFailureTests
{
    [Fact]
    public async Task Successful_login_redirects_when_success_audit_persistence_fails()
    {
        using var harness = new Harness();
        using var client = harness.Factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            HandleCookies = true,
        });
        var loginPage = await client.GetStringAsync("/account/login");

        var response = await client.PostAsync("/account/login", new FormUrlEncodedContent(
            new Dictionary<string, string>
            {
                ["__RequestVerificationToken"] = ExtractAntiforgeryToken(loginPage),
                ["Username"] = harness.User.Username,
                ["Password"] = "Correct-password!42",
            }));

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal("/account", response.Headers.Location?.OriginalString);
        Assert.Equal(1, harness.SignIns);
        Assert.True(harness.SuccessAuditAttempted);
    }

    private static string ExtractAntiforgeryToken(string html) => WebUtility.HtmlDecode(
        Regex.Match(html, "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"")
            .Groups[1]
            .Value);

    private sealed class Harness : IDisposable
    {
        private readonly SyntheticHostWebApplicationFactory baseFactory;

        public Harness()
        {
            baseFactory = new SyntheticHostWebApplicationFactory();
            Factory = baseFactory.WithWebHostBuilder(builder => builder
                .UseEnvironment("Development")
                .UseTestSetting("BootstrapAdmin:Username", string.Empty)
                .UseTestSetting("BootstrapAdmin:Password", string.Empty)
                .UseTestSetting("Smtp:Enabled", "false")
                .UseTestSetting("SliderCaptcha:Enabled", "false")
                .UseTestSetting("WebAuthn:Enabled", "false")
                .ConfigureTestServices(services =>
                {
                    services.Remove(services.Single(
                        descriptor => descriptor.ImplementationType == typeof(BootstrapAdminHostedService)));
                    services.RemoveAll<IUserService>();
                    services.RemoveAll<ITotpService>();
                    services.RemoveAll<IWebSignInService>();
                    services.RemoveAll<ILoginAuditService>();

                    services.AddScoped(_ => Proxy.Create<IUserService>((method, _) => method.Name switch
                    {
                        nameof(IUserService.ValidateCredentialsAsync) => User,
                        _ => throw new NotSupportedException(method.Name),
                    }));
                    services.AddScoped(_ => Proxy.Create<ITotpService>((method, _) => method.Name switch
                    {
                        nameof(ITotpService.IsEnabledAsync) => false,
                        _ => throw new NotSupportedException(method.Name),
                    }));
                    services.AddScoped(_ => Proxy.Create<IWebSignInService>((_, _) =>
                    {
                        SignIns++;
                        return null;
                    }));
                    services.AddScoped(_ => Proxy.Create<ILoginAuditService>((method, args) =>
                    {
                        if (method.Name != nameof(ILoginAuditService.RecordAsync))
                            throw new NotSupportedException(method.Name);

                        var record = Assert.IsType<LoginAuditRecord>(args![0]);
                        if (!record.IsSuccessful)
                            return null;

                        SuccessAuditAttempted = true;
                        throw new InvalidOperationException("Audit storage is unavailable.");
                    }));
                }));
        }

        public User User { get; } = User.Create("alice", "Correct-password!42", "Alice");
        public WebApplicationFactory<AppWebModule> Factory { get; }
        public int SignIns { get; private set; }
        public bool SuccessAuditAttempted { get; private set; }

        public void Dispose()
        {
            Factory.Dispose();
            baseFactory.Dispose();
        }
    }
}
