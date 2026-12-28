using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using System.Net;
using System.Text.RegularExpressions;
using System.Text.Json;
using NexusAuth.Application.Users;
using NexusAuth.Domain.AggregateRoots.Users;
using NexusAuth.Shared.OAuth;
using Xunit;

namespace NexusAuth.Host.IntegrationTests;

public sealed class ProviderHostTests : IClassFixture<SyntheticHostWebApplicationFactory>
{
    private readonly WebApplicationFactory<AppWebModule> factory;

    public ProviderHostTests(SyntheticHostWebApplicationFactory factory)
    {
        this.factory = factory.WithWebHostBuilder(builder => builder
            .UseEnvironment("Development")
            .UseTestSetting("BootstrapAdmin:Username", string.Empty)
            .UseTestSetting("BootstrapAdmin:Password", string.Empty)
            .ConfigureTestServices(services => services.Remove(
                services.Single(descriptor => descriptor.ImplementationType == typeof(BootstrapAdminHostedService)))));
    }

    [Fact]
    public void Synthetic_host_does_not_open_a_process_wide_log_file()
    {
        var root = factory.Services.GetRequiredService<IWebHostEnvironment>().ContentRootPath;
        Assert.False(Directory.Exists(Path.Combine(root, "logs")));
    }

    [Fact]
    public async Task Discovery_endpoint_is_available_when_the_real_provider_host_starts()
    {
        using var client = factory.CreateClient();

        var response = await client.GetAsync("/.well-known/openid-configuration");

        response.EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task Jwks_endpoint_publishes_public_signing_keys()
    {
        using var client = factory.CreateClient();

        using var document = JsonDocument.Parse(await client.GetStringAsync("/.well-known/jwks.json"));
        var keys = document.RootElement.GetProperty("keys");

        Assert.NotEmpty(keys.EnumerateArray());
        foreach (var key in keys.EnumerateArray())
        {
            Assert.True(key.TryGetProperty("kid", out _));
            Assert.False(key.TryGetProperty("d", out _));
        }
    }

    [Fact]
    public async Task Change_password_page_requires_an_authenticated_provider_session()
    {
        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
        });

        var response = await client.GetAsync("/account/change-password");

        Assert.Equal(System.Net.HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal("/account/login", response.Headers.Location?.AbsolutePath);
    }

    [Fact]
    public async Task Passkey_management_requires_an_authenticated_provider_session()
    {
        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        var response = await client.GetAsync("/account/passkeys");
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal("/account/login", response.Headers.Location?.AbsolutePath);
    }

    [Fact]
    public async Task Registration_page_returns_not_found_when_self_registration_is_disabled()
    {
        using var client = factory.CreateClient();

        var response = await client.GetAsync("/account/register");

        Assert.Equal(System.Net.HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task Login_page_hides_registration_link_when_self_registration_is_disabled()
    {
        using var client = factory.CreateClient();

        var response = await client.GetAsync("/account/login");

        response.EnsureSuccessStatusCode();
        var page = await response.Content.ReadAsStringAsync();
        Assert.DoesNotContain("/Account/Register", page);
        Assert.DoesNotContain("创建账号", page);
    }

    [Fact]
    public async Task Registration_post_returns_not_found_when_self_registration_is_disabled()
    {
        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
        });

        var response = await client.PostAsync(
            "/account/register",
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["Username"] = "disabled-user",
                ["Nickname"] = "Disabled User",
                ["Email"] = "disabled@example.com",
                ["Password"] = "Password123!",
                ["ConfirmPassword"] = "Password123!",
            }));

        Assert.Equal(System.Net.HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task Registration_page_is_available_to_anonymous_users_when_self_registration_is_enabled()
    {
        using var enabledFactory = factory.WithWebHostBuilder(builder => builder
            .UseTestSetting("SelfRegistration:Enabled", "true"));
        using var client = enabledFactory.CreateClient();

        var response = await client.GetAsync("/account/register");

        response.EnsureSuccessStatusCode();
        var page = await response.Content.ReadAsStringAsync();
        Assert.Contains("创建账号", page);
        Assert.Contains("登录账号", page);
        Assert.Contains("确认密码", page);
    }

    [Fact]
    public async Task Enabled_slider_captcha_registration_page_contains_png_challenge_without_target_coordinate()
    {
        using var enabledFactory = factory.WithWebHostBuilder(builder => builder
            .UseTestSetting("SelfRegistration:Enabled", "true")
            .UseTestSetting("SliderCaptcha:Enabled", "true"));
        using var client = enabledFactory.CreateClient();

        var page = await client.GetStringAsync("/account/register");

        Assert.Contains("data:image/png;base64,", page);
        Assert.Contains("name=\"SliderCaptchaToken\"", page);
        Assert.Contains("name=\"SliderCaptchaOffset\"", page);
        Assert.DoesNotContain("data-target=", page);
        Assert.DoesNotContain("dataset.target", page);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Missing_or_invalid_registration_captcha_does_not_create_user(bool submitInvalidCaptcha)
    {
        var users = new RecordingRegistrationUserService();
        using var enabledFactory = factory.WithWebHostBuilder(builder => builder
            .UseTestSetting("SelfRegistration:Enabled", "true")
            .UseTestSetting("SliderCaptcha:Enabled", "true")
            .ConfigureTestServices(services =>
            {
                services.RemoveAll<IUserService>();
                services.AddSingleton<IUserService>(users);
            }));
        using var client = enabledFactory.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            HandleCookies = true,
        });
        var registrationPage = await client.GetStringAsync("/account/register");
        var antiforgeryToken = ExtractHiddenInput(registrationPage, "__RequestVerificationToken");
        var form = new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = antiforgeryToken,
            ["Username"] = "captcha-user",
            ["Nickname"] = "Captcha User",
            ["Email"] = "captcha@example.com",
            ["Password"] = "Password123!",
            ["ConfirmPassword"] = "Password123!",
        };
        if (submitInvalidCaptcha)
        {
            form["SliderCaptchaToken"] = "invalid-token";
            form["SliderCaptchaOffset"] = "120";
        }

        var response = await client.PostAsync("/account/register", new FormUrlEncodedContent(form));

        response.EnsureSuccessStatusCode();
        var page = WebUtility.HtmlDecode(await response.Content.ReadAsStringAsync());
        Assert.Contains("请完成拼图验证。", page);
        Assert.Equal(0, users.RegisterCount);
    }

    [Fact]
    public async Task Login_page_shows_registration_link_when_self_registration_is_enabled()
    {
        using var enabledFactory = factory.WithWebHostBuilder(builder => builder
            .UseTestSetting("SelfRegistration:Enabled", "true"));
        using var client = enabledFactory.CreateClient();

        var response = await client.GetAsync("/account/login");

        response.EnsureSuccessStatusCode();
        var page = await response.Content.ReadAsStringAsync();
        Assert.Contains("/Account/Register", page);
        Assert.Contains("创建账号", page);
    }

    [Fact]
    public async Task Login_page_hides_passkey_action_when_webauthn_is_disabled()
    {
        using var client = factory.CreateClient();

        var page = await client.GetStringAsync("/account/login");

        Assert.DoesNotContain("Sign in with a passkey", page);
    }

    [Fact]
    public async Task Enabled_webauthn_shows_passkey_login_action()
    {
        using var enabledFactory = factory.WithWebHostBuilder(builder =>
            builder.UseTestSetting("WebAuthn:Enabled", "true"));
        using var client = enabledFactory.CreateClient();

        var loginPage = await client.GetStringAsync("/account/login");

        Assert.Contains("Sign in with a passkey", loginPage);
    }

    [Fact]
    public async Task Enabled_slider_captcha_does_not_publish_its_target_coordinate()
    {
        using var enabledFactory = factory.WithWebHostBuilder(builder =>
            builder.UseTestSetting("SliderCaptcha:Enabled", "true"));
        using var client = enabledFactory.CreateClient();

        var loginPage = await client.GetStringAsync("/account/login");

        Assert.Contains("data:image/png;base64,", loginPage);
        Assert.DoesNotContain("data-target=", loginPage);
        Assert.DoesNotContain("dataset.target", loginPage);
    }

    [Theory]
    [InlineData("/account/login")]
    [InlineData("/account/register")]
    public async Task Captcha_refresh_returns_new_images_without_the_answer(string path)
    {
        using var enabledFactory = factory.WithWebHostBuilder(builder => builder
            .UseTestSetting("SliderCaptcha:Enabled", "true")
            .UseTestSetting("SelfRegistration:Enabled", "true"));
        using var client = enabledFactory.CreateClient();
        var first = await client.GetAsync(path + "?handler=Captcha");
        var second = await client.GetAsync(path + "?handler=Captcha");
        first.EnsureSuccessStatusCode(); second.EnsureSuccessStatusCode();
        var json = await first.Content.ReadAsStringAsync();
        Assert.Contains("pieceDataUrl", json);
        Assert.Contains("no-store", first.Headers.CacheControl!.ToString());
        Assert.DoesNotContain("targetOffset", json, StringComparison.OrdinalIgnoreCase);
        Assert.NotEqual(json, await second.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Passkey_enrollment_requires_an_authenticated_session()
    {
        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
        });

        var response = await client.GetAsync("/account/PasskeyEnrollment?token=invalid");

        Assert.Equal(System.Net.HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal("/account/login", response.Headers.Location?.AbsolutePath);
    }

    [Fact]
    public async Task Invalid_authorization_request_is_displayed_on_the_provider_error_page()
    {
        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
        });

        var response = await client.GetAsync(
            $"/connect/authorize?response_type={OAuthResponseTypes.Code}");

        Assert.Equal(System.Net.HttpStatusCode.Redirect, response.StatusCode);
        var location = response.Headers.Location?.ToString();
        Assert.StartsWith("/oauth/error", location);
        Assert.Contains("error=invalid_request", location);
    }

    private static string ExtractHiddenInput(string html, string name)
    {
        var match = Regex.Match(
            html,
            $"<input[^>]*name=\"{Regex.Escape(name)}\"[^>]*value=\"(?<value>[^\"]+)\"[^>]*>",
            RegexOptions.IgnoreCase);
        Assert.True(match.Success, $"Hidden input '{name}' was not found.");
        return WebUtility.HtmlDecode(match.Groups["value"].Value);
    }
}

internal sealed class RecordingRegistrationUserService : IUserService
{
    public int RegisterCount { get; private set; }

    public Task<Guid> RegisterAsync(
        string username,
        string rawPassword,
        string nickname,
        string? email = null,
        string? phoneNumber = null,
        Gender gender = Gender.Unknown,
        string? ethnicity = null,
        CancellationToken ct = default)
    {
        RegisterCount++;
        return Task.FromResult(Guid.NewGuid());
    }

    public Task<User?> ValidateCredentialsAsync(string identifier, string rawPassword, CancellationToken ct = default) =>
        Task.FromResult<User?>(null);

    public Task<User?> FindByIdAsync(Guid id, CancellationToken ct = default) =>
        Task.FromResult<User?>(null);

    public Task ChangePasswordAsync(Guid userId, string currentPassword, string newPassword, CancellationToken ct = default) =>
        throw new NotSupportedException();
}
