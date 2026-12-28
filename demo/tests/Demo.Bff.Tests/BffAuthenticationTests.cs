using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using Microsoft.Net.Http.Headers;
using NexusAuth.Extension;
using Xunit;

namespace Demo.Bff.Tests;

public sealed class BffAuthenticationTests
{
    public static IEnumerable<object[]> VariantCases
    {
        get
        {
            yield return new object[] { BffVariant.PrivateKeyJwt };
            yield return new object[] { BffVariant.ClientSecretBasic };
        }
    }

    public static IEnumerable<object[]> LoginRejectionCases
    {
        get
        {
            foreach (var variant in Enum.GetValues<BffVariant>())
            {
                foreach (var failure in Enum.GetValues<LoginIdentityFailure>())
                    yield return new object[] { variant, failure };
            }
        }
    }

    public static IEnumerable<object[]> RefreshRejectionCases
    {
        get
        {
            foreach (var variant in Enum.GetValues<BffVariant>())
            {
                foreach (var failure in Enum.GetValues<RefreshIdentityFailure>())
                    yield return new object[] { variant, failure };
            }
        }
    }

    public static IEnumerable<object[]> FlowSecretFailureCases
    {
        get
        {
            foreach (var variant in Enum.GetValues<BffVariant>())
            {
                foreach (var failure in Enum.GetValues<FlowSecretFailure>())
                    yield return new object[] { variant, failure };
            }
        }
    }

    public static IEnumerable<object[]> RejectedLogoutSourceCases
    {
        get
        {
            foreach (var variant in Enum.GetValues<BffVariant>())
            {
                foreach (var source in Enum.GetValues<LogoutSource>())
                    yield return new object[] { variant, source };
            }
        }
    }

    public static IEnumerable<object[]> PendingFlowCapacityCases
    {
        get
        {
            foreach (var variant in Enum.GetValues<BffVariant>())
            {
                foreach (var capacity in new[] { 4, 8, 16 })
                    yield return new object[] { variant, capacity };
            }
        }
    }

    [Theory]
    [MemberData(nameof(VariantCases))]
    public async Task Valid_login_and_auto_refresh_preserve_the_identity(BffVariant variant)
    {
        using var application = CreateApplication(variant);
        var provider = application.Provider;
        provider.InitialExpiresIn = 1;
        using var client = application.CreateClient();

        var login = await StartLoginAsync(client, provider, variant);
        using var callback = await CompleteCallbackAsync(client, login);

        Assert.Equal(HttpStatusCode.Redirect, callback.StatusCode);
        Assert.Equal(FrontendBaseUrl(variant) + "/auth/callback", callback.Headers.Location!.AbsoluteUri);
        Assert.NotNull(provider.LastLoginIdTokenSubject);
        Assert.Equal(provider.LastLoginIdTokenSubject, provider.LastLoginUserInfoSubject);

        using var meResponse = await client.GetAsync("/api/auth/me");
        Assert.Equal(HttpStatusCode.OK, meResponse.StatusCode);
        Assert.True(meResponse.Headers.Contains("Set-Cookie"));

        var me = await meResponse.Content.ReadFromJsonAsync<MeResponse>();
        Assert.NotNull(me);
        Assert.True(me!.IsAuthenticated);
        Assert.Equal(provider.LastLoginIdTokenSubject, me.User.Sub);
        Assert.Equal(me.User.Sub, provider.LastRefreshIdTokenSubject);
        Assert.Equal(me.User.Sub, provider.LastRefreshUserInfoSubject);
        Assert.Equal(1, provider.AuthorizationCodeRequests);
        Assert.Equal(1, provider.RefreshRequests);

        using var profileResponse = await client.GetAsync("/api/profile");
        Assert.Equal(HttpStatusCode.OK, profileResponse.StatusCode);
        var profile = await profileResponse.Content.ReadFromJsonAsync<ProfileResponse>();
        Assert.NotNull(profile);
        Assert.Equal(me.User.Sub, profile!.User.Sub);
        Assert.Equal(1, provider.RefreshRequests);

        Assert.Equal(ExpectedClientAuthentication(variant), provider.LastValidatedClientAuthentication);
        Assert.Empty(provider.ClientAuthenticationFailures);
        Assert.Empty(provider.UnexpectedRequests);
    }

    [Theory]
    [MemberData(nameof(VariantCases))]
    public async Task Capacity_exhaustion_rejects_new_login_without_evicting_pending_flow(
        BffVariant variant)
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero));
        using var application = CreateApplication(
            variant,
            flowStateCapacity: 1,
            flowStateLifetime: TimeSpan.FromMinutes(10),
            timeProvider: clock);
        var provider = application.Provider;
        using var client = application.CreateClient();

        var firstLogin = await StartLoginAsync(client, provider, variant);

        using var rejectedResponse = await client.GetAsync("/api/auth/login");
        Assert.Equal(HttpStatusCode.TooManyRequests, rejectedResponse.StatusCode);
        Assert.False(rejectedResponse.Headers.Contains("Set-Cookie"));

        using var rejectedDocument = JsonDocument.Parse(
            await rejectedResponse.Content.ReadAsStringAsync());
        var rejectedBody = rejectedDocument.RootElement;
        Assert.Equal("login_capacity_exceeded", rejectedBody.GetProperty("error").GetString());
        Assert.Single(rejectedBody.EnumerateObject());
        Assert.False(rejectedBody.TryGetProperty("authorizeUrl", out _));
        Assert.Equal(0, provider.AuthorizationCodeRequests);

        using var firstCallback = await CompleteCallbackAsync(client, firstLogin);
        Assert.Equal(HttpStatusCode.Redirect, firstCallback.StatusCode);
        Assert.Equal(
            FrontendBaseUrl(variant) + "/auth/callback",
            firstCallback.Headers.Location!.AbsoluteUri);
        Assert.Equal(1, provider.AuthorizationCodeRequests);

        var replacementLogin = await StartLoginAsync(client, provider, variant);
        using var replacementCallback = await CompleteCallbackAsync(client, replacementLogin);
        Assert.Equal(HttpStatusCode.Redirect, replacementCallback.StatusCode);
        Assert.Equal(
            FrontendBaseUrl(variant) + "/auth/callback",
            replacementCallback.Headers.Location!.AbsoluteUri);
        Assert.Equal(2, provider.AuthorizationCodeRequests);
        Assert.Empty(provider.ClientAuthenticationFailures);
        Assert.Empty(provider.UnexpectedRequests);
    }

    [Theory]
    [MemberData(nameof(PendingFlowCapacityCases))]
    public async Task Pending_login_flows_obey_small_capacity_and_expire_for_multiple_clients(
        BffVariant variant,
        int capacity)
    {
        var lifetime = TimeSpan.FromMinutes(10);
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero));
        using var application = CreateApplication(
            variant,
            flowStateCapacity: capacity,
            flowStateLifetime: lifetime,
            timeProvider: clock);
        var provider = application.Provider;
        using var firstClient = application.CreateClient();
        using var secondClient = application.CreateClient();

        for (var index = 0; index < capacity; index++)
        {
            var client = index % 2 == 0 ? firstClient : secondClient;
            await StartLoginAsync(client, provider, variant);
        }

        using var rejectedResponse = await secondClient.GetAsync("/api/auth/login");
        Assert.Equal(HttpStatusCode.TooManyRequests, rejectedResponse.StatusCode);
        Assert.False(rejectedResponse.Headers.Contains("Set-Cookie"));

        clock.Advance(lifetime + TimeSpan.FromSeconds(1));

        var replacementLogin = await StartLoginAsync(secondClient, provider, variant);
        using var replacementCallback = await CompleteCallbackAsync(secondClient, replacementLogin);
        Assert.Equal(HttpStatusCode.Redirect, replacementCallback.StatusCode);
        Assert.Equal(
            FrontendBaseUrl(variant) + "/auth/callback",
            replacementCallback.Headers.Location!.AbsoluteUri);
        Assert.Equal(1, provider.AuthorizationCodeRequests);
        Assert.Empty(provider.ClientAuthenticationFailures);
        Assert.Empty(provider.UnexpectedRequests);
    }

    [Theory]
    [MemberData(nameof(VariantCases))]
    public async Task Logout_with_trusted_origin_clears_the_local_session(BffVariant variant)
    {
        using var application = CreateApplication(variant);
        var provider = application.Provider;
        provider.InitialExpiresIn = 3600;
        using var client = application.CreateClient();

        var login = await StartLoginAsync(client, provider, variant);
        using var callback = await CompleteCallbackAsync(client, login);
        Assert.Equal(HttpStatusCode.Redirect, callback.StatusCode);

        using var logout = await LogoutAsync(
            client,
            origin: FrontendBaseUrl(variant));

        Assert.Equal(HttpStatusCode.OK, logout.StatusCode);
        AssertSessionCookieDeleted(logout, variant);
        Assert.Equal(2, provider.RevocationRequests);

        using var logoutBody = JsonDocument.Parse(await logout.Content.ReadAsStringAsync());
        var logoutUrl = logoutBody.RootElement.GetProperty("logoutUrl").GetString();
        Assert.Contains(OidcTestProvider.Authority + "/connect/endsession", logoutUrl);

        using var me = await client.GetAsync("/api/auth/me");
        Assert.Equal(HttpStatusCode.Unauthorized, me.StatusCode);
        Assert.Empty(provider.ClientAuthenticationFailures);
        Assert.Empty(provider.UnexpectedRequests);
    }

    [Theory]
    [MemberData(nameof(VariantCases))]
    public async Task Offline_logout_removes_browser_cookie_but_an_unexpired_copy_remains_local(BffVariant variant)
    {
        using var application = CreateApplication(variant);
        var provider = application.Provider;
        provider.InitialExpiresIn = 3600;
        using var client = application.CreateClient();
        var login = await StartLoginAsync(client, provider, variant);
        using var callback = await CompleteCallbackAsync(client, login);
        var cookies = callback.Headers.GetValues("Set-Cookie")
            .Select(value => SetCookieHeaderValue.Parse(value))
            .Where(cookie => cookie.Name.ToString().StartsWith(SessionCookieName(variant), StringComparison.Ordinal)
                && !IsDeletionCookie(cookie))
            .Select(cookie => $"{cookie.Name}={cookie.Value}");
        using var copy = application.CreateClientWithoutCookies();
        copy.DefaultRequestHeaders.Add("Cookie", string.Join("; ", cookies));

        provider.RevocationUnavailable = true;
        using var logout = await LogoutAsync(client, origin: FrontendBaseUrl(variant));
        Assert.Equal(HttpStatusCode.OK, logout.StatusCode);
        AssertSessionCookieDeleted(logout, variant);
        Assert.True(provider.RevocationRequests > 0);
        using var local = await client.GetAsync("/api/auth/me");
        Assert.Equal(HttpStatusCode.Unauthorized, local.StatusCode);
        using var existing = await copy.GetAsync("/api/auth/me");
        Assert.Equal(HttpStatusCode.OK, existing.StatusCode);
        Assert.Equal(0, provider.RefreshRequests);
    }

    [Theory]
    [MemberData(nameof(RejectedLogoutSourceCases))]
    public async Task Logout_without_a_trusted_source_preserves_the_local_session(
        BffVariant variant,
        LogoutSource source)
    {
        using var application = CreateApplication(variant);
        var provider = application.Provider;
        provider.InitialExpiresIn = 3600;
        using var client = application.CreateClient();

        var login = await StartLoginAsync(client, provider, variant);
        using var callback = await CompleteCallbackAsync(client, login);
        Assert.Equal(HttpStatusCode.Redirect, callback.StatusCode);

        var headerValue = source switch
        {
            LogoutSource.UntrustedOrigin => "https://untrusted.example",
            LogoutSource.NullOrigin => "null",
            LogoutSource.OriginWithPath => FrontendBaseUrl(variant) + "/unexpected",
            LogoutSource.UntrustedReferer => "https://untrusted.example/account",
            LogoutSource.Missing => null,
            _ => throw new ArgumentOutOfRangeException(nameof(source), source, null),
        };
        using var logout = source switch
        {
            LogoutSource.UntrustedReferer =>
                await LogoutAsync(client, referer: headerValue),
            LogoutSource.Missing =>
                await LogoutAsync(client),
            _ =>
                await LogoutAsync(client, origin: headerValue),
        };

        Assert.Equal(HttpStatusCode.Forbidden, logout.StatusCode);
        AssertSessionCookieNotDeleted(logout, variant);
        Assert.Equal(0, provider.RevocationRequests);

        using var body = JsonDocument.Parse(await logout.Content.ReadAsStringAsync());
        Assert.Equal(
            "untrusted_logout_origin",
            body.RootElement.GetProperty("error").GetString());

        using var me = await client.GetAsync("/api/auth/me");
        Assert.Equal(HttpStatusCode.OK, me.StatusCode);
        Assert.Empty(provider.ClientAuthenticationFailures);
        Assert.Empty(provider.UnexpectedRequests);
    }

    [Theory]
    [MemberData(nameof(VariantCases))]
    public async Task Logout_accepts_a_trusted_referer_when_origin_is_absent(BffVariant variant)
    {
        using var application = CreateApplication(variant);
        var provider = application.Provider;
        provider.InitialExpiresIn = 3600;
        using var client = application.CreateClient();

        var login = await StartLoginAsync(client, provider, variant);
        using var callback = await CompleteCallbackAsync(client, login);
        Assert.Equal(HttpStatusCode.Redirect, callback.StatusCode);

        using var logout = await LogoutAsync(
            client,
            referer: FrontendBaseUrl(variant) + "/");

        Assert.Equal(HttpStatusCode.OK, logout.StatusCode);
        AssertSessionCookieDeleted(logout, variant);
        Assert.Equal(2, provider.RevocationRequests);
        Assert.Empty(provider.ClientAuthenticationFailures);
        Assert.Empty(provider.UnexpectedRequests);
    }

    [Theory]
    [MemberData(nameof(VariantCases))]
    public async Task Logout_with_a_trusted_origin_still_clears_an_invalid_local_session(
        BffVariant variant)
    {
        using var application = CreateApplication(variant);
        var provider = application.Provider;
        provider.InitialExpiresIn = 1;
        using var client = application.CreateClient();

        var login = await StartLoginAsync(client, provider, variant);
        using var callback = await CompleteCallbackAsync(client, login);
        Assert.Equal(HttpStatusCode.Redirect, callback.StatusCode);

        provider.RejectRefresh = true;
        using var logout = await LogoutAsync(
            client,
            origin: FrontendBaseUrl(variant));

        Assert.Equal(HttpStatusCode.OK, logout.StatusCode);
        AssertSessionCookieDeleted(logout, variant);
        Assert.Equal(0, provider.RevocationRequests);
        Assert.Equal(1, provider.RefreshRequests);

        using var me = await client.GetAsync("/api/auth/me");
        Assert.Equal(HttpStatusCode.Unauthorized, me.StatusCode);
        Assert.Empty(provider.ClientAuthenticationFailures);
        Assert.Empty(provider.UnexpectedRequests);
    }

    [Theory]
    [MemberData(nameof(VariantCases))]
    public async Task Provider_error_callback_consumes_the_bound_flow(BffVariant variant)
    {
        using var application = CreateApplication(variant, flowStateCapacity: 1);
        var provider = application.Provider;
        using var client = application.CreateClient();

        var login = await StartLoginAsync(client, provider, variant);

        using var providerErrorResponse = await CompleteCallbackAsync(
            client,
            login,
            error: "access_denied");
        Assert.Equal(HttpStatusCode.Redirect, providerErrorResponse.StatusCode);
        Assert.Equal(
            FrontendBaseUrl(variant) + "/login?error=access_denied",
            providerErrorResponse.Headers.Location!.AbsoluteUri);
        Assert.Equal(0, provider.AuthorizationCodeRequests);

        var replacementLogin = await StartLoginAsync(client, provider, variant);
        using var replacementCallback = await CompleteCallbackAsync(client, replacementLogin);
        Assert.Equal(HttpStatusCode.Redirect, replacementCallback.StatusCode);
        Assert.Equal(
            FrontendBaseUrl(variant) + "/auth/callback",
            replacementCallback.Headers.Location!.AbsoluteUri);
        Assert.Equal(1, provider.AuthorizationCodeRequests);
        Assert.Empty(provider.ClientAuthenticationFailures);
        Assert.Empty(provider.UnexpectedRequests);
    }

    [Theory]
    [MemberData(nameof(FlowSecretFailureCases))]
    public async Task Token_callback_with_missing_flow_secrets_is_invalid_without_token_exchange(
        BffVariant variant,
        FlowSecretFailure failure)
    {
        using var application = CreateApplication(variant);
        var provider = application.Provider;
        var state = Guid.NewGuid().ToString("N");
        var browserBinding = Guid.NewGuid().ToString("N");
        var flow = failure switch
        {
            FlowSecretFailure.MissingCodeVerifier => new FlowState(
                HashBrowserBinding(browserBinding),
                null,
                "test-nonce"),
            FlowSecretFailure.BlankCodeVerifier => new FlowState(
                HashBrowserBinding(browserBinding),
                " ",
                "test-nonce"),
            FlowSecretFailure.MissingNonce => new FlowState(
                HashBrowserBinding(browserBinding),
                "test-code-verifier",
                null),
            FlowSecretFailure.BlankNonce => new FlowState(
                HashBrowserBinding(browserBinding),
                "test-code-verifier",
                "\t"),
            _ => throw new ArgumentOutOfRangeException(nameof(failure), failure, null),
        };
        await application.Services
            .GetRequiredService<IFlowStateStore>()
            .AddAsync(state, flow);

        using var client = application.CreateClientWithoutCookies();
        var login = new LoginFlow(
            state,
            "unused",
            "unused",
            $"{SessionCookieName(variant)}.OidcState={browserBinding}");
        using var callback = await CompleteCallbackAsync(client, login);

        Assert.Equal(HttpStatusCode.Redirect, callback.StatusCode);
        Assert.Equal(
            FrontendBaseUrl(variant) + "/login?error=invalid_callback",
            callback.Headers.Location!.AbsoluteUri);
        Assert.Equal(0, provider.AuthorizationCodeRequests);
        Assert.Empty(provider.ClientAuthenticationFailures);
        Assert.Empty(provider.UnexpectedRequests);
    }

    [Theory]
    [MemberData(nameof(VariantCases))]
    public async Task Expired_flow_releases_capacity_and_cannot_complete(BffVariant variant)
    {
        var lifetime = TimeSpan.FromMinutes(10);
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero));
        using var application = CreateApplication(
            variant,
            flowStateCapacity: 1,
            flowStateLifetime: lifetime,
            timeProvider: clock);
        var provider = application.Provider;
        using var client = application.CreateClient();

        var expiredLogin = await StartLoginAsync(client, provider, variant);
        clock.Advance(lifetime + TimeSpan.FromSeconds(1));

        var replacementLogin = await StartLoginAsync(client, provider, variant);
        using var replacementCallback = await CompleteCallbackAsync(client, replacementLogin);
        Assert.Equal(HttpStatusCode.Redirect, replacementCallback.StatusCode);
        Assert.Equal(
            FrontendBaseUrl(variant) + "/auth/callback",
            replacementCallback.Headers.Location!.AbsoluteUri);

        using var noCookieClient = application.CreateClientWithoutCookies();
        using var expiredCallback = await CompleteCallbackAsync(
            noCookieClient,
            expiredLogin,
            sendCapturedCookie: true);

        Assert.Equal(HttpStatusCode.Redirect, expiredCallback.StatusCode);
        Assert.Equal(
            FrontendBaseUrl(variant) + "/login?error=invalid_callback",
            expiredCallback.Headers.Location!.AbsoluteUri);
        Assert.Equal(1, provider.AuthorizationCodeRequests);
        Assert.Empty(provider.ClientAuthenticationFailures);
        Assert.Empty(provider.UnexpectedRequests);
    }

    [Theory]
    [MemberData(nameof(VariantCases))]
    public async Task Successful_login_flows_use_independent_pkce_verifiers_and_nonces(
        BffVariant variant)
    {
        using var application = CreateApplication(variant);
        var provider = application.Provider;
        using var client = application.CreateClient();

        var firstLogin = await StartLoginAsync(client, provider, variant);
        using var firstCallback = await CompleteCallbackAsync(client, firstLogin);
        Assert.Equal(HttpStatusCode.Redirect, firstCallback.StatusCode);
        Assert.Equal(
            FrontendBaseUrl(variant) + "/auth/callback",
            firstCallback.Headers.Location!.AbsoluteUri);
        var firstVerifier = provider.LastAuthorizationCodeVerifier;
        Assert.False(string.IsNullOrWhiteSpace(firstVerifier));

        var secondLogin = await StartLoginAsync(client, provider, variant);
        using var secondCallback = await CompleteCallbackAsync(client, secondLogin);
        Assert.Equal(HttpStatusCode.Redirect, secondCallback.StatusCode);
        Assert.Equal(
            FrontendBaseUrl(variant) + "/auth/callback",
            secondCallback.Headers.Location!.AbsoluteUri);
        var secondVerifier = provider.LastAuthorizationCodeVerifier;
        Assert.False(string.IsNullOrWhiteSpace(secondVerifier));

        Assert.NotEqual(firstLogin.State, secondLogin.State);
        Assert.NotEqual(firstLogin.StateCookieHeader, secondLogin.StateCookieHeader);
        Assert.NotEqual(firstLogin.Nonce, secondLogin.Nonce);
        Assert.NotEqual(firstLogin.CodeChallenge, secondLogin.CodeChallenge);
        Assert.NotEqual(firstVerifier, secondVerifier);
        Assert.Equal(2, provider.AuthorizationCodeRequests);
        Assert.Empty(provider.ClientAuthenticationFailures);
        Assert.Empty(provider.UnexpectedRequests);
    }

    [Theory]
    [MemberData(nameof(VariantCases))]
    public async Task Successful_callback_is_one_time_and_replay_does_not_request_another_token(
        BffVariant variant)
    {
        using var application = CreateApplication(variant);
        var provider = application.Provider;
        using var client = application.CreateClient();

        var login = await StartLoginAsync(client, provider, variant);
        using var callback = await CompleteCallbackAsync(client, login);

        Assert.Equal(HttpStatusCode.Redirect, callback.StatusCode);
        Assert.Equal(
            FrontendBaseUrl(variant) + "/auth/callback",
            callback.Headers.Location!.AbsoluteUri);
        Assert.Equal(1, provider.AuthorizationCodeRequests);

        using var replayClient = application.CreateClientWithoutCookies();
        using var replay = await CompleteCallbackAsync(
            replayClient,
            login,
            sendCapturedCookie: true);

        Assert.Equal(HttpStatusCode.Redirect, replay.StatusCode);
        Assert.Equal(
            FrontendBaseUrl(variant) + "/login?error=invalid_callback",
            replay.Headers.Location!.AbsoluteUri);
        Assert.Equal(1, provider.AuthorizationCodeRequests);
        Assert.Empty(provider.ClientAuthenticationFailures);
        Assert.Empty(provider.UnexpectedRequests);
    }

    [Theory]
    [MemberData(nameof(LoginRejectionCases))]
    public async Task Login_rejections_cover_identity_mismatches(
        BffVariant variant,
        LoginIdentityFailure failure)
    {
        using var application = CreateApplication(variant);
        var provider = application.Provider;
        provider.LoginFailure = failure;
        using var client = application.CreateClient();

        var login = await StartLoginAsync(client, provider, variant);
        using var callback = await CompleteCallbackAsync(client, login);

        Assert.Equal(HttpStatusCode.Redirect, callback.StatusCode);
        Assert.Equal(
            FrontendBaseUrl(variant) + "/login?error=invalid_id_token",
            callback.Headers.Location!.AbsoluteUri);

        using var me = await client.GetAsync("/api/auth/me");
        Assert.Equal(HttpStatusCode.Unauthorized, me.StatusCode);
        Assert.Equal(1, provider.AuthorizationCodeRequests);
        Assert.Empty(provider.ClientAuthenticationFailures);
        Assert.Empty(provider.UnexpectedRequests);
    }

    [Theory]
    [MemberData(nameof(RefreshRejectionCases))]
    public async Task Refresh_rejections_invalidate_the_cookie_session(
        BffVariant variant,
        RefreshIdentityFailure failure)
    {
        using var application = CreateApplication(variant);
        var provider = application.Provider;
        provider.InitialExpiresIn = 1;
        provider.RefreshFailure = failure;
        using var client = application.CreateClient();

        var login = await StartLoginAsync(client, provider, variant);
        using var callback = await CompleteCallbackAsync(client, login);

        Assert.Equal(HttpStatusCode.Redirect, callback.StatusCode);
        Assert.Equal(FrontendBaseUrl(variant) + "/auth/callback", callback.Headers.Location!.AbsoluteUri);
        Assert.NotNull(provider.LastLoginIdTokenSubject);
        Assert.Equal(provider.LastLoginIdTokenSubject, provider.LastLoginUserInfoSubject);

        using var me = await client.GetAsync("/api/auth/me");
        Assert.Equal(HttpStatusCode.Unauthorized, me.StatusCode);
        Assert.Equal(1, provider.RefreshRequests);
        Assert.Empty(provider.ClientAuthenticationFailures);
        Assert.Empty(provider.UnexpectedRequests);
    }

    [Theory]
    [MemberData(nameof(VariantCases))]
    public void Machine_jwt_options_are_fixed_to_the_secure_contract(BffVariant variant)
    {
        using var application = CreateApplication(variant);
        var options = application.Services
            .GetRequiredService<IOptionsMonitor<JwtBearerOptions>>()
            .Get(JwtBearerDefaults.AuthenticationScheme);
        var validation = options.TokenValidationParameters;

        Assert.Equal(OidcTestProvider.Authority, options.Authority);
        Assert.True(validation.ValidateIssuer);
        Assert.Equal(OidcTestProvider.Authority, validation.ValidIssuer);
        Assert.True(validation.ValidateAudience);
        Assert.Equal(OidcTestProvider.Audience, validation.ValidAudience);
        Assert.True(validation.ValidateIssuerSigningKey);
        Assert.True(validation.RequireSignedTokens);
        Assert.True(validation.RequireExpirationTime);
        Assert.Equal([SecurityAlgorithms.RsaSha256], validation.ValidAlgorithms);
        Assert.False(options.MapInboundClaims);
    }

    private static IBffApplication CreateApplication(
        BffVariant variant,
        int flowStateCapacity = 10_000,
        TimeSpan? flowStateLifetime = null,
        TimeProvider? timeProvider = null) =>
        variant switch
        {
            BffVariant.PrivateKeyJwt => new PrivateKeyJwtBffApplicationFactory(
                flowStateCapacity,
                flowStateLifetime,
                timeProvider),
            BffVariant.ClientSecretBasic => new ClientSecretBffApplicationFactory(
                flowStateCapacity,
                flowStateLifetime,
                timeProvider),
            _ => throw new ArgumentOutOfRangeException(nameof(variant), variant, null),
        };

    private static async Task<LoginFlow> StartLoginAsync(
        HttpClient client,
        OidcTestProvider provider,
        BffVariant variant)
    {
        using var response = await client.GetAsync("/api/auth/login");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var body = await response.Content.ReadFromJsonAsync<LoginStartResponse>();
        Assert.NotNull(body);

        var authorizationUri = new Uri(body!.AuthorizeUrl, UriKind.Absolute);
        Assert.Equal(OidcTestProvider.Authority + "/authorize", authorizationUri.GetLeftPart(UriPartial.Path));

        var query = QueryHelpers.ParseQuery(authorizationUri.Query);
        var state = query["state"].ToString();
        var nonce = query["nonce"].ToString();
        var codeChallenge = query["code_challenge"].ToString();
        Assert.False(string.IsNullOrWhiteSpace(state));
        Assert.False(string.IsNullOrWhiteSpace(nonce));
        Assert.False(string.IsNullOrWhiteSpace(codeChallenge));

        var stateCookieHeader = ReadRequiredStateCookie(response, variant);
        provider.RegisterAuthorization(nonce, codeChallenge);
        return new LoginFlow(state, nonce, codeChallenge, stateCookieHeader);
    }

    private static async Task<HttpResponseMessage> CompleteCallbackAsync(
        HttpClient client,
        LoginFlow login,
        string? error = null,
        bool sendCapturedCookie = false)
    {
        var parameters = new Dictionary<string, string?>
        {
            ["state"] = login.State,
        };
        if (string.IsNullOrWhiteSpace(error))
            parameters["code"] = "test-authorization-code";
        else
            parameters["error"] = error;

        using var request = new HttpRequestMessage(
            HttpMethod.Get,
            QueryHelpers.AddQueryString("/signin-oidc", parameters));
        if (sendCapturedCookie)
            request.Headers.TryAddWithoutValidation("Cookie", login.StateCookieHeader);

        return await client.SendAsync(request);
    }

    private static async Task<HttpResponseMessage> LogoutAsync(
        HttpClient client,
        string? origin = null,
        string? referer = null)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/auth/logout");
        if (origin is not null)
            request.Headers.TryAddWithoutValidation("Origin", origin);
        if (referer is not null)
            request.Headers.TryAddWithoutValidation("Referer", referer);

        return await client.SendAsync(request);
    }

    private static void AssertSessionCookieDeleted(
        HttpResponseMessage response,
        BffVariant variant)
    {
        var sessionCookie = Assert.Single(GetSessionSetCookies(response, variant));
        Assert.True(IsDeletionCookie(sessionCookie));
    }

    private static void AssertSessionCookieNotDeleted(
        HttpResponseMessage response,
        BffVariant variant)
    {
        Assert.DoesNotContain(
            GetSessionSetCookies(response, variant),
            IsDeletionCookie);
    }

    private static SetCookieHeaderValue[] GetSessionSetCookies(
        HttpResponseMessage response,
        BffVariant variant)
    {
        if (!response.Headers.TryGetValues("Set-Cookie", out var values))
            return [];

        var sessionCookieName = SessionCookieName(variant);
        return values
            .Select(value => SetCookieHeaderValue.Parse(value))
            .Where(cookie => string.Equals(
                cookie.Name.ToString(),
                sessionCookieName,
                StringComparison.Ordinal))
            .ToArray();
    }

    private static bool IsDeletionCookie(SetCookieHeaderValue cookie) =>
        cookie.Expires is { } expires && expires <= DateTimeOffset.UtcNow
        || cookie.MaxAge is { } maxAge && maxAge <= TimeSpan.Zero;

    private static string ReadRequiredStateCookie(
        HttpResponseMessage response,
        BffVariant variant)
    {
        var stateCookieName = SessionCookieName(variant) + ".OidcState";
        var stateCookies = response.Headers.GetValues("Set-Cookie")
            .Select(cookie => SetCookieHeaderValue.Parse(cookie))
            .Where(cookie => string.Equals(
                cookie.Name.ToString(),
                stateCookieName,
                StringComparison.Ordinal))
            .ToArray();

        Assert.Single(stateCookies);
        return $"{stateCookies[0].Name}={stateCookies[0].Value}";
    }

    private static string SessionCookieName(BffVariant variant) =>
        variant == BffVariant.PrivateKeyJwt
            ? ".Demo.Bff.Tests.PrivateKeyJwt"
            : ".Demo.Bff.Tests.ClientSecret";

    private static string FrontendBaseUrl(BffVariant variant) =>
        variant == BffVariant.PrivateKeyJwt
            ? "http://localhost:5200"
            : "http://localhost:5300";

    private static string ExpectedClientAuthentication(BffVariant variant) =>
        variant == BffVariant.PrivateKeyJwt
            ? "private_key_jwt"
            : "client_secret_basic";

    private static string HashBrowserBinding(string browserBinding) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(browserBinding)));

    private sealed record LoginStartResponse(string AuthorizeUrl);

    private sealed record LoginFlow(
        string State,
        string Nonce,
        string CodeChallenge,
        string StateCookieHeader);

    private sealed record MeResponse(bool IsAuthenticated, TestUser User);

    private sealed record ProfileResponse(TestUser User);

    private sealed record TestUser(string Sub, string? Name, string? PreferredUsername, string? Email);
}

public enum FlowSecretFailure
{
    MissingCodeVerifier,
    BlankCodeVerifier,
    MissingNonce,
    BlankNonce,
}

public enum LogoutSource
{
    Missing,
    UntrustedOrigin,
    NullOrigin,
    OriginWithPath,
    UntrustedReferer,
}
