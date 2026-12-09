extern alias ClientSecretBff;
extern alias PrivateKeyBff;

using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using Xunit;

using ClientSecretProgram = ClientSecretBff::Program;
using PrivateKeyProgram = PrivateKeyBff::Program;

namespace Demo.Bff.Tests;

public sealed class DemoBffTests
{
    public static IEnumerable<object[]> Variants()
    {
        yield return ["private_key_jwt"];
        yield return ["client_secret_basic"];
    }

    public static IEnumerable<object[]> LoginIdentityFailures()
    {
        IdTokenFailure[] failures =
        [
            IdTokenFailure.WrongIssuer,
            IdTokenFailure.WrongAlgorithm,
            IdTokenFailure.WrongAudience,
            IdTokenFailure.WrongNonce,
            IdTokenFailure.MissingNonce,
            IdTokenFailure.EmptySubject,
        ];

        foreach (var variant in new[] { "private_key_jwt", "client_secret_basic" })
        foreach (var failure in failures)
            yield return [variant, failure];
    }

    public static IEnumerable<object[]> UserInfoSubjectFailures()
    {
        foreach (var variant in new[] { "private_key_jwt", "client_secret_basic" })
        foreach (var subject in new[] { string.Empty, "fictitious-subject-b" })
            yield return [variant, subject];
    }

    public static IEnumerable<object[]> RefreshSubjectFailures()
    {
        foreach (var variant in new[] { "private_key_jwt", "client_secret_basic" })
        foreach (var subject in new[] { string.Empty, "fictitious-subject-b" })
            yield return [variant, subject];
    }

    [Theory]
    [MemberData(nameof(Variants))]
    public async Task Login_and_refresh_keep_the_original_subject(string variant)
    {
        using var harness = BffHarness.Create(variant);
        using var client = harness.CreateClient();

        var flow = await StartLogin(client, harness.Provider);
        var callback = await client.GetAsync($"/signin-oidc?state={Uri.EscapeDataString(flow.State)}&code=fictitious-code");

        Assert.Equal(HttpStatusCode.Redirect, callback.StatusCode);
        Assert.Equal("https://frontend.test/auth/callback", callback.Headers.Location!.ToString());

        var profile = await client.GetAsync("/api/profile");
        Assert.Equal(HttpStatusCode.OK, profile.StatusCode);
        var profileBody = await profile.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("fictitious-subject-a", profileBody.GetProperty("user").GetProperty("sub").GetString());

        Assert.Equal(1, harness.Provider.RefreshRequestCount);
        Assert.Contains("access-initial", harness.Provider.UserInfoTokens);
        Assert.Contains("access-rotated", harness.Provider.UserInfoTokens);
    }

    [Theory]
    [MemberData(nameof(LoginIdentityFailures))]
    public async Task Login_rejects_invalid_id_token_identity(string variant, IdTokenFailure failure)
    {
        using var harness = BffHarness.Create(variant);
        harness.Provider.IdTokenFailure = failure;
        using var client = harness.CreateClient();

        var flow = await StartLogin(client, harness.Provider);
        var callback = await client.GetAsync($"/signin-oidc?state={Uri.EscapeDataString(flow.State)}&code=fictitious-code");

        Assert.Equal(HttpStatusCode.Redirect, callback.StatusCode);
        var location = new Uri(callback.Headers.Location!.ToString());
        Assert.Equal("invalid_id_token", GetQuery(location, "error"));
        Assert.Empty(harness.Provider.UserInfoTokens);
    }

    [Theory]
    [MemberData(nameof(UserInfoSubjectFailures))]
    public async Task Login_rejects_empty_or_mismatched_userinfo_subject(string variant, string userInfoSubject)
    {
        using var harness = BffHarness.Create(variant);
        harness.Provider.LoginUserInfoSubject = userInfoSubject;
        using var client = harness.CreateClient();

        var flow = await StartLogin(client, harness.Provider);
        var callback = await client.GetAsync($"/signin-oidc?state={Uri.EscapeDataString(flow.State)}&code=fictitious-code");

        Assert.Equal(HttpStatusCode.Redirect, callback.StatusCode);
        var location = new Uri(callback.Headers.Location!.ToString());
        Assert.Equal("userinfo_subject_mismatch", GetQuery(location, "error"));
    }

    [Theory]
    [MemberData(nameof(RefreshSubjectFailures))]
    public async Task Refresh_rejects_empty_or_mismatched_userinfo_subject(string variant, string refreshedSubject)
    {
        using var harness = BffHarness.Create(variant);
        using var client = harness.CreateClient();
        await CompleteLogin(client, harness.Provider);

        harness.Provider.RefreshUserInfoSubject = refreshedSubject;
        var profile = await client.GetAsync("/api/profile");

        Assert.Equal(HttpStatusCode.Unauthorized, profile.StatusCode);
        Assert.Equal(1, harness.Provider.RefreshRequestCount);
    }

    [Theory]
    [MemberData(nameof(Variants))]
    public async Task Refresh_rejects_mismatched_new_id_token_subject(string variant)
    {
        using var harness = BffHarness.Create(variant);
        using var client = harness.CreateClient();
        await CompleteLogin(client, harness.Provider);

        harness.Provider.RefreshIdToken = RefreshIdTokenValue.ValidWithMismatchedSubject;
        var profile = await client.GetAsync("/api/profile");

        Assert.Equal(HttpStatusCode.Unauthorized, profile.StatusCode);
    }

    [Theory]
    [InlineData(RefreshIdTokenValue.Null)]
    [InlineData(RefreshIdTokenValue.Empty)]
    [InlineData(RefreshIdTokenValue.Number)]
    public async Task Refresh_rejects_present_but_invalid_id_token_value(RefreshIdTokenValue value)
    {
        using var harness = BffHarness.Create("client_secret_basic");
        using var client = harness.CreateClient();
        await CompleteLogin(client, harness.Provider);

        harness.Provider.RefreshIdToken = value;
        var profile = await client.GetAsync("/api/profile");

        Assert.Equal(HttpStatusCode.Unauthorized, profile.StatusCode);
        Assert.Equal(1, harness.Provider.RefreshRequestCount);
    }

    [Theory]
    [InlineData(RefreshTokenValue.Number)]
    [InlineData(RefreshTokenValue.AccessTokenNumber)]
    [InlineData(RefreshTokenValue.ExpiresInString)]
    [InlineData(RefreshTokenValue.RootArray)]
    public async Task Refresh_rejects_malformed_token_response_without_throwing(RefreshTokenValue value)
    {
        using var harness = BffHarness.Create("client_secret_basic");
        using var client = harness.CreateClient();
        await CompleteLogin(client, harness.Provider);

        harness.Provider.RefreshTokenValue = value;
        var profile = await client.GetAsync("/api/profile");

        Assert.Equal(HttpStatusCode.Unauthorized, profile.StatusCode);
    }

    [Theory]
    [MemberData(nameof(Variants))]
    public void Jwt_options_explicitly_fix_issuer_algorithm_and_claim_mapping(string variant)
    {
        using var harness = BffHarness.Create(variant);
        var options = harness.Services.GetRequiredService<IOptionsMonitor<JwtBearerOptions>>()
            .Get(JwtBearerDefaults.AuthenticationScheme);

        Assert.False(options.MapInboundClaims);
        Assert.True(options.TokenValidationParameters.ValidateIssuer);
        Assert.Equal(TestOidcProvider.TrustedIssuer, options.TokenValidationParameters.ValidIssuer);
        Assert.True(options.TokenValidationParameters.ValidateAudience);
        Assert.Equal("demo-bff-api", options.TokenValidationParameters.ValidAudience);
        Assert.Equal([SecurityAlgorithms.RsaSha256], options.TokenValidationParameters.ValidAlgorithms);
    }

    [Theory]
    [MemberData(nameof(Variants))]
    public async Task Machine_api_accepts_valid_token_and_rejects_untrusted_validation_inputs(string variant)
    {
        using var harness = BffHarness.Create(variant);
        using var client = harness.CreateClient();

        var valid = await CallMachineApi(client, harness.Provider.CreateAccessToken(
            TestOidcProvider.TrustedIssuer,
            "demo-bff-api",
            SecurityAlgorithms.RsaSha256));
        Assert.True(
            valid.StatusCode == HttpStatusCode.OK,
            $"Expected OK, got {(int)valid.StatusCode}. {string.Join(" | ", valid.Headers.WwwAuthenticate)}");

        var wrongIssuer = await CallMachineApi(client, harness.Provider.CreateAccessToken(
            TestOidcProvider.TrustedIssuer + "/untrusted",
            "demo-bff-api",
            SecurityAlgorithms.RsaSha256));
        Assert.Equal(HttpStatusCode.Unauthorized, wrongIssuer.StatusCode);

        var wrongAlgorithm = await CallMachineApi(client, harness.Provider.CreateAccessToken(
            TestOidcProvider.TrustedIssuer,
            "demo-bff-api",
            SecurityAlgorithms.RsaSsaPssSha256));
        Assert.Equal(HttpStatusCode.Unauthorized, wrongAlgorithm.StatusCode);

        var wrongAudience = await CallMachineApi(client, harness.Provider.CreateAccessToken(
            TestOidcProvider.TrustedIssuer,
            "other-api",
            SecurityAlgorithms.RsaSha256));
        Assert.Equal(HttpStatusCode.Unauthorized, wrongAudience.StatusCode);
    }

    private static async Task CompleteLogin(HttpClient client, TestOidcProvider provider)
    {
        var flow = await StartLogin(client, provider);
        var callback = await client.GetAsync($"/signin-oidc?state={Uri.EscapeDataString(flow.State)}&code=fictitious-code");
        Assert.Equal(HttpStatusCode.Redirect, callback.StatusCode);
        Assert.Equal("https://frontend.test/auth/callback", callback.Headers.Location!.ToString());
    }

    private static async Task<LoginFlow> StartLogin(HttpClient client, TestOidcProvider provider)
    {
        var response = await client.GetAsync("/api/auth/login");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<LoginResponse>();
        var uri = new Uri(body!.AuthorizeUrl);
        var state = GetQuery(uri, "state");
        provider.ExpectedNonce = GetQuery(uri, "nonce");
        return new LoginFlow(state);
    }

    private static async Task<HttpResponseMessage> CallMachineApi(HttpClient client, string token)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/m2m/profile");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return await client.SendAsync(request);
    }

    private static string GetQuery(Uri uri, string name)
        => QueryHelpers.ParseQuery(uri.Query)[name].ToString();

    private sealed record LoginResponse(string AuthorizeUrl);

    private sealed record LoginFlow(string State);
}

internal sealed class BffHarness : IDisposable
{
    private readonly WebApplicationFactory<PrivateKeyProgram>? privateKeyFactory;
    private readonly WebApplicationFactory<ClientSecretProgram>? clientSecretFactory;

    private BffHarness(
        TestOidcProvider provider,
        WebApplicationFactory<PrivateKeyProgram>? privateKeyFactory = null,
        WebApplicationFactory<ClientSecretProgram>? clientSecretFactory = null)
    {
        Provider = provider;
        this.privateKeyFactory = privateKeyFactory;
        this.clientSecretFactory = clientSecretFactory;
    }

    public TestOidcProvider Provider { get; }

    public IServiceProvider Services => privateKeyFactory?.Services ?? clientSecretFactory!.Services;

    public static BffHarness Create(string variant)
    {
        using var clientAssertionKey = RSA.Create(2048);
        var provider = new TestOidcProvider(variant);
        var privateKeyPem = clientAssertionKey.ExportPkcs8PrivateKeyPem();

        if (variant == "private_key_jwt")
        {
            return new BffHarness(
                provider,
                new TestBffFactory<PrivateKeyProgram>(provider, variant, privateKeyPem));
        }

        return new BffHarness(
            provider,
            clientSecretFactory: new TestBffFactory<ClientSecretProgram>(provider, variant, privateKeyPem));
    }

    public HttpClient CreateClient()
        => privateKeyFactory?.CreateClient(new WebApplicationFactoryClientOptions
            {
                AllowAutoRedirect = false,
            })
           ?? clientSecretFactory!.CreateClient(new WebApplicationFactoryClientOptions
           {
               AllowAutoRedirect = false,
           });

    public void Dispose()
    {
        privateKeyFactory?.Dispose();
        clientSecretFactory?.Dispose();
        Provider.Dispose();
    }
}

internal sealed class TestBffFactory<TProgram>(
    TestOidcProvider provider,
    string variant,
    string clientAssertionPrivateKeyPem) : WebApplicationFactory<TProgram>
    where TProgram : class
{
    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder
            .UseEnvironment("Development")
            .ConfigureAppConfiguration((_, configuration) =>
            {
                var values = new Dictionary<string, string?>
                {
                    ["Frontend:BaseUrl"] = "https://frontend.test",
                    ["Session:CookieLifetimeMinutes"] = "3",
                    ["NexusAuth:Authority"] = TestOidcProvider.Authority,
                    ["NexusAuth:ClientId"] = provider.ClientId,
                    ["NexusAuth:TokenEndpointAuthMethod"] = variant,
                    ["NexusAuth:ClientSecret"] = "fictitious-client-secret",
                    ["NexusAuth:ClientAssertionPrivateKeyPem"] = clientAssertionPrivateKeyPem,
                    ["NexusAuth:ClientAssertionSigningAlg"] = SecurityAlgorithms.RsaSha256,
                    ["NexusAuth:ClientAssertionSigningKid"] = "fictitious-client-key",
                    ["NexusAuth:RedirectUri"] = "https://bff.test/signin-oidc",
                    ["NexusAuth:PostLogoutRedirectUri"] = "https://frontend.test/",
                    ["NexusAuth:Scope"] = "openid profile email offline_access demo-bff-api",
                    ["Jwt:Issuer"] = TestOidcProvider.TrustedIssuer,
                    ["Jwt:Audience"] = "demo-bff-api",
                    ["Jwt:ValidAlgorithms:0"] = SecurityAlgorithms.RsaSha256,
                    ["MachineApi:RequiredScope"] = "demo-bff-api",
                    ["MachineApi:AllowedClientIds:0"] = "demo-cc",
                };
                configuration.AddInMemoryCollection(values);
            })
            .ConfigureTestServices(services =>
            {
                services.RemoveAll<IHttpClientFactory>();
                services.AddSingleton<IHttpClientFactory>(new StubHttpClientFactory(provider));
                services.PostConfigure<JwtBearerOptions>(
                    JwtBearerDefaults.AuthenticationScheme,
                    options => options.TokenValidationParameters.IssuerSigningKeys =
                        [provider.SigningKey]);
            });
    }
}

internal sealed class StubHttpClientFactory(TestOidcProvider provider) : IHttpClientFactory
{
    public HttpClient CreateClient(string name) => new(provider, disposeHandler: false);
}

internal sealed class TestOidcProvider : HttpMessageHandler
{
    public const string Authority = "https://identity.test";
    public const string TrustedIssuer = Authority + "/trusted-issuer";

    private readonly RSA signingKey = RSA.Create(2048);
    private readonly List<string> userInfoTokens = [];

    public TestOidcProvider(string variant)
    {
        ClientId = variant == "private_key_jwt" ? "fictitious-bff-private" : "fictitious-bff-secret";
    }

    public string ClientId { get; }

    public string? ExpectedNonce { get; set; }

    public IdTokenFailure IdTokenFailure { get; set; }

    public string LoginUserInfoSubject { get; set; } = "fictitious-subject-a";

    public string? RefreshUserInfoSubject { get; set; }

    public RefreshIdTokenValue RefreshIdToken { get; set; }

    public RefreshTokenValue RefreshTokenValue { get; set; }

    public int RefreshRequestCount { get; private set; }

    public IReadOnlyList<string> UserInfoTokens => userInfoTokens;

    public SecurityKey SigningKey => new RsaSecurityKey(signingKey)
    {
        KeyId = "fictitious-signing-key",
    };

    public string CreateAccessToken(string issuer, string audience, string algorithm)
    {
        var credentials = new SigningCredentials(
            new RsaSecurityKey(signingKey) { KeyId = "fictitious-signing-key" },
            algorithm);
        var claims = new[]
        {
            new Claim("sub", "demo-cc"),
            new Claim("client_id", "demo-cc"),
            new Claim("scope", "demo-bff-api"),
            new Claim("token_use", "access_token"),
        };
        var token = new JwtSecurityToken(
            issuer,
            audience,
            claims,
            DateTime.UtcNow.AddMinutes(-1),
            DateTime.UtcNow.AddMinutes(5),
            credentials);
        return new JwtSecurityTokenHandler().WriteToken(token);
    }

    protected override async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        var path = request.RequestUri!.AbsolutePath;
        if (request.Method == HttpMethod.Get && path == "/.well-known/openid-configuration")
            return Json(new
            {
                issuer = TrustedIssuer,
                authorization_endpoint = Authority + "/authorize",
                token_endpoint = Authority + "/token",
                userinfo_endpoint = Authority + "/userinfo",
                jwks_uri = Authority + "/jwks",
                revocation_endpoint = Authority + "/revoke",
            });

        if (request.Method == HttpMethod.Get && path == "/jwks")
            return Json(new
            {
                keys = new[] { PublicJwk(signingKey, "fictitious-signing-key") },
            });

        if (request.Method == HttpMethod.Post && path == "/token")
            return await HandleTokenAsync(request, cancellationToken);

        if (request.Method == HttpMethod.Get && path == "/userinfo")
        {
            var accessToken = request.Headers.Authorization?.Parameter ?? string.Empty;
            userInfoTokens.Add(accessToken);
            var subject = accessToken == "access-rotated"
                ? RefreshUserInfoSubject ?? "fictitious-subject-a"
                : LoginUserInfoSubject;
            return Json(new
            {
                sub = subject,
                name = "Fictitious User",
                preferred_username = "fictitious-user",
                email = "fictitious@example.test",
            });
        }

        if (request.Method == HttpMethod.Post && path == "/revoke")
            return new HttpResponseMessage(HttpStatusCode.OK);

        return new HttpResponseMessage(HttpStatusCode.NotFound);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
            signingKey.Dispose();
        base.Dispose(disposing);
    }

    private async Task<HttpResponseMessage> HandleTokenAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        var form = QueryHelpers.ParseQuery(
            await request.Content!.ReadAsStringAsync(cancellationToken));

        if (form["grant_type"] == "refresh_token")
        {
            RefreshRequestCount++;
            if (RefreshTokenValue == RefreshTokenValue.RootArray)
                return Json(Array.Empty<object>());

            object? idToken = RefreshIdToken switch
            {
                RefreshIdTokenValue.ValidWithMismatchedSubject => CreateIdToken(
                    "fictitious-subject-b",
                    IdTokenFailure.None,
                    expectedNonce: null),
                RefreshIdTokenValue.Null => null,
                RefreshIdTokenValue.Empty => string.Empty,
                RefreshIdTokenValue.Number => 42,
                _ => null,
            };

            var response = new Dictionary<string, object?>
            {
                ["access_token"] = RefreshTokenValue == RefreshTokenValue.AccessTokenNumber
                    ? 42
                    : "access-rotated",
                ["refresh_token"] = RefreshTokenValue == RefreshTokenValue.Number
                    ? 42
                    : "refresh-rotated",
                ["expires_in"] = RefreshTokenValue == RefreshTokenValue.ExpiresInString
                    ? "3600"
                    : 3600,
                ["token_type"] = "Bearer",
            };
            if (RefreshIdToken != RefreshIdTokenValue.Absent)
                response["id_token"] = idToken;

            return Json(response);
        }

        return Json(new
        {
            access_token = "access-initial",
            refresh_token = "refresh-initial",
            id_token = CreateIdToken(
                IdTokenFailure == IdTokenFailure.EmptySubject ? string.Empty : "fictitious-subject-a",
                IdTokenFailure,
                ExpectedNonce),
            expires_in = 0,
            token_type = "Bearer",
        });
    }

    private string CreateIdToken(string subject, IdTokenFailure failure, string? expectedNonce)
    {
        var issuer = failure == IdTokenFailure.WrongIssuer
            ? TrustedIssuer + "/untrusted"
            : TrustedIssuer;
        var audience = failure == IdTokenFailure.WrongAudience
            ? "other-client"
            : ClientId;
        var algorithm = failure == IdTokenFailure.WrongAlgorithm
            ? SecurityAlgorithms.RsaSsaPssSha256
            : SecurityAlgorithms.RsaSha256;

        var claims = new List<Claim>();
        if (failure != IdTokenFailure.EmptySubject)
            claims.Add(new Claim("sub", subject));

        if (failure == IdTokenFailure.WrongNonce)
            claims.Add(new Claim("nonce", "fictitious-wrong-nonce"));
        else if (failure != IdTokenFailure.MissingNonce && expectedNonce is not null)
            claims.Add(new Claim("nonce", expectedNonce));

        var credentials = new SigningCredentials(
            new RsaSecurityKey(signingKey) { KeyId = "fictitious-signing-key" },
            algorithm);
        var token = new JwtSecurityToken(
            issuer,
            audience,
            claims,
            DateTime.UtcNow.AddMinutes(-1),
            DateTime.UtcNow.AddMinutes(5),
            credentials);
        return new JwtSecurityTokenHandler().WriteToken(token);
    }

    private static object PublicJwk(RSA key, string kid)
    {
        var parameters = key.ExportParameters(false);
        return new
        {
            kty = "RSA",
            use = "sig",
            kid,
            alg = SecurityAlgorithms.RsaSha256,
            n = Base64UrlEncoder.Encode(parameters.Modulus!),
            e = Base64UrlEncoder.Encode(parameters.Exponent!),
        };
    }

    private static HttpResponseMessage Json(object value)
    {
        var json = JsonSerializer.Serialize(value);
        return new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json"),
        };
    }
}

public enum IdTokenFailure
{
    None,
    WrongIssuer,
    WrongAlgorithm,
    WrongAudience,
    WrongNonce,
    MissingNonce,
    EmptySubject,
}

public enum RefreshIdTokenValue
{
    Absent,
    Null,
    Empty,
    Number,
    ValidWithMismatchedSubject,
}

public enum RefreshTokenValue
{
    None,
    Number,
    AccessTokenNumber,
    ExpiresInString,
    RootArray,
}
