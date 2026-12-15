using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.Net.Http.Headers;
using NexusAuth.Application.Services.Authorization;
using NexusAuth.Application.Services.OIDC;
using NexusAuth.Application.Services.Security;
using NexusAuth.Application.Users;
using NexusAuth.Domain.AggregateRoots.Users;
using NexusAuth.Domain.Entities;
using NexusAuth.Domain.Repositories;
using NexusAuth.Host.Controllers;
using NexusAuth.Shared.OAuth;
using Xunit;

namespace NexusAuth.Host.IntegrationTests;

/// <summary>
/// prompt=login and max_age must force exactly one re-authentication instead of looping forever,
/// and an existing cookie session must still satisfy the current user security policy.
/// </summary>
public sealed class AuthorizeReauthenticationTests : IClassFixture<AuthorizeReauthenticationTests.SharedUser>
{
    private const string RedirectUri = "https://client.example/callback";
    private readonly IDataProtectionProvider dataProtection = new EphemeralDataProtectionProvider();
    private readonly User user;
    private readonly InMemoryAuthorizationReauthenticationStore reauthenticationStore = new();
    private readonly TestBrowser browser = new();

    public AuthorizeReauthenticationTests(SharedUser shared)
    {
        user = shared.User;
    }

    [Fact]
    public async Task Prompt_login_forces_one_reauthentication_and_then_issues_a_code()
    {
        var staleSession = Principal(DateTimeOffset.UtcNow.AddHours(-1));
        var first = CreateController(
            staleSession,
            AuthorizeUrl($"prompt={OidcPromptValues.Login}"),
            out var firstAuthentication);

        var loginRedirect = Assert.IsType<RedirectResult>(await InvokeAsync(first));

        Assert.Equal(1, firstAuthentication.SignOutCount);
        var returnUrl = ExtractReturnUrl(loginRedirect.Url);
        var returnQuery = QueryHelpers.ParseQuery(new Uri("https://issuer.example" + returnUrl).Query);
        Assert.Equal("login", returnQuery["prompt"].ToString());
        Assert.False(string.IsNullOrWhiteSpace(returnQuery[AuthorizeController.ReauthenticationParameterName]));

        // The user signs in again and the login page redirects back to the same authorize URL.
        var freshSession = Principal(DateTimeOffset.UtcNow);
        var second = CreateController(freshSession, returnUrl, out var secondAuthentication);

        var callback = Assert.IsType<RedirectResult>(await InvokeAsync(second));

        Assert.Equal(0, secondAuthentication.SignOutCount);
        Assert.StartsWith(RedirectUri, callback.Url);
        Assert.Equal("code-123", QueryHelpers.ParseQuery(new Uri(callback.Url).Query)["code"].ToString());
    }

    [Fact]
    public async Task Reauthentication_marker_is_consumed_after_issuing_one_authorization_code()
    {
        var first = CreateController(
            Principal(DateTimeOffset.UtcNow.AddHours(-1)),
            AuthorizeUrl($"prompt={OidcPromptValues.Login}"),
            out _);
        var returnUrl = ExtractReturnUrl(Assert.IsType<RedirectResult>(await InvokeAsync(first)).Url);
        var sessionId = Guid.NewGuid();
        var freshSession = Principal(DateTimeOffset.UtcNow, sessionId);

        var completed = CreateController(freshSession, returnUrl, out _);
        var callback = Assert.IsType<RedirectResult>(await InvokeAsync(completed));
        Assert.Equal("code-123", QueryHelpers.ParseQuery(new Uri(callback.Url).Query)["code"].ToString());

        var replay = CreateController(freshSession, returnUrl, out var replayAuthentication);
        var replayResult = Assert.IsType<RedirectResult>(await InvokeAsync(replay));

        Assert.StartsWith("/account/login?returnUrl=", replayResult.Url);
        Assert.Equal(1, replayAuthentication.SignOutCount);
    }

    [Fact]
    public async Task Reauthentication_marker_cannot_be_replayed_on_another_authorization_request()
    {
        var first = CreateController(
            Principal(DateTimeOffset.UtcNow.AddHours(-1)),
            AuthorizeUrl($"prompt={OidcPromptValues.Login}"),
            out _);
        var returnUrl = ExtractReturnUrl(Assert.IsType<RedirectResult>(await InvokeAsync(first)).Url);
        var alteredRequest = returnUrl.Replace("state=state-1", "state=state-2", StringComparison.Ordinal);
        var replay = CreateController(
            Principal(DateTimeOffset.UtcNow),
            alteredRequest,
            out var authentication);

        var result = Assert.IsType<RedirectResult>(await InvokeAsync(replay));

        Assert.StartsWith("/account/login?returnUrl=", result.Url);
        Assert.Equal(1, authentication.SignOutCount);
    }

    [Fact]
    public async Task Reauthentication_marker_is_bound_to_the_first_session_after_login()
    {
        var first = CreateController(
            Principal(DateTimeOffset.UtcNow.AddHours(-1)),
            AuthorizeUrl($"prompt={OidcPromptValues.Login}%20{OidcPromptValues.Consent}"),
            out _);
        var returnUrl = ExtractReturnUrl(Assert.IsType<RedirectResult>(await InvokeAsync(first)).Url);
        var consentStore = new InMemoryConsentStore();

        var consent = CreateController(
            Principal(DateTimeOffset.UtcNow),
            returnUrl,
            out _,
            consentStore: consentStore);
        Assert.StartsWith("/consent?", Assert.IsType<RedirectResult>(await InvokeAsync(consent)).Url);

        var otherSession = CreateController(
            Principal(DateTimeOffset.UtcNow),
            returnUrl,
            out var authentication,
            consentStore: consentStore);
        var result = Assert.IsType<RedirectResult>(await InvokeAsync(otherSession));

        Assert.StartsWith("/account/login?returnUrl=", result.Url);
        Assert.Equal(1, authentication.SignOutCount);
    }

    [Fact]
    public async Task Parallel_prompt_login_transactions_keep_independent_browser_cookies()
    {
        var staleSession = Principal(DateTimeOffset.UtcNow.AddHours(-1));
        var first = CreateController(
            staleSession,
            AuthorizeUrl($"prompt={OidcPromptValues.Login}"),
            out _);
        var firstReturnUrl = ExtractReturnUrl(
            Assert.IsType<RedirectResult>(await InvokeAsync(first)).Url);

        var second = CreateController(
            staleSession,
            AuthorizeUrl($"prompt={OidcPromptValues.Login}").Replace(
                "state=state-1",
                "state=state-2",
                StringComparison.Ordinal),
            out _);
        var secondReturnUrl = ExtractReturnUrl(
            Assert.IsType<RedirectResult>(await InvokeAsync(second)).Url);

        var freshSession = Principal(DateTimeOffset.UtcNow);
        var firstCallback = CreateController(freshSession, firstReturnUrl, out _);
        var firstResponse = Assert.IsType<RedirectResult>(await InvokeAsync(firstCallback));
        Assert.Equal(
            "state-1",
            QueryHelpers.ParseQuery(new Uri(firstResponse.Url).Query)["state"].ToString());

        var secondCallback = CreateController(freshSession, secondReturnUrl, out _);
        var secondResponse = Assert.IsType<RedirectResult>(await InvokeAsync(secondCallback));
        Assert.Equal(
            "state-2",
            QueryHelpers.ParseQuery(new Uri(secondResponse.Url).Query)["state"].ToString());
    }

    [Theory]
    [InlineData("Always", true)]
    [InlineData("SameAsRequest", false)]
    public async Task Reauthentication_cookie_honors_host_secure_policy_on_http(
        string cookieSecurePolicy,
        bool expectedSecure)
    {
        var controller = CreateController(
            Principal(DateTimeOffset.UtcNow.AddHours(-1)),
            AuthorizeUrl($"prompt={OidcPromptValues.Login}"),
            out _,
            securityOptions: new NexusAuthSecurityOptions
            {
                CookieSecurePolicy = cookieSecurePolicy,
            });

        await InvokeAsync(controller);

        Assert.False(controller.Request.IsHttps);
        var cookie = Assert.Single(
                controller.Response.Headers.SetCookie,
                value => value?.StartsWith("NexusAuth.Reauthentication.", StringComparison.Ordinal) == true)
            ?? throw new InvalidOperationException("The reauthentication cookie was not issued.");
        Assert.Equal(
            expectedSecure,
            cookie.Contains("; secure", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task Marker_prebuilt_in_another_browser_cannot_satisfy_the_victims_session()
    {
        var attackerBrowser = new TestBrowser();
        var anonymous = CreateController(
            new ClaimsPrincipal(new ClaimsIdentity()),
            AuthorizeUrl($"prompt={OidcPromptValues.Login}"),
            out _,
            browser: attackerBrowser);
        var returnUrl = ExtractReturnUrl(Assert.IsType<RedirectResult>(await InvokeAsync(anonymous)).Url);

        var victim = CreateController(
            Principal(DateTimeOffset.UtcNow),
            returnUrl,
            out var authentication,
            browser: new TestBrowser());

        var result = Assert.IsType<RedirectResult>(await InvokeAsync(victim));

        Assert.StartsWith("/account/login?returnUrl=", result.Url);
        Assert.Equal(1, authentication.SignOutCount);
    }

    [Fact]
    public async Task Anonymous_prompt_login_request_needs_only_the_first_login()
    {
        var anonymous = CreateController(
            new ClaimsPrincipal(new ClaimsIdentity()),
            AuthorizeUrl($"prompt={OidcPromptValues.Login}"),
            out var firstAuthentication);

        var returnUrl = ExtractReturnUrl(Assert.IsType<RedirectResult>(await InvokeAsync(anonymous)).Url);

        Assert.Equal(0, firstAuthentication.SignOutCount);
        Assert.Contains(AuthorizeController.ReauthenticationParameterName, returnUrl);
        var second = CreateController(Principal(DateTimeOffset.UtcNow), returnUrl, out var secondAuthentication);
        var callback = Assert.IsType<RedirectResult>(await InvokeAsync(second));
        Assert.StartsWith(RedirectUri, callback.Url);
        Assert.Equal(0, secondAuthentication.SignOutCount);
    }

    [Fact]
    public async Task Reauthentication_rejects_a_session_in_the_same_second_created_before_the_transaction()
    {
        var first = CreateController(
            Principal(DateTimeOffset.UtcNow.AddHours(-1)),
            AuthorizeUrl($"prompt={OidcPromptValues.Login}"),
            out _);
        var returnUrl = ExtractReturnUrl(Assert.IsType<RedirectResult>(await InvokeAsync(first)).Url);
        var authenticatedAt = reauthenticationStore.LatestCreatedAt;
        var sessionId = Guid.NewGuid();

        var replayWithOldSession = CreateController(
            Principal(authenticatedAt, sessionId, authenticatedAt.AddMilliseconds(-200)),
            returnUrl,
            out var authentication);
        var result = Assert.IsType<RedirectResult>(await InvokeAsync(replayWithOldSession));

        Assert.StartsWith("/account/login?returnUrl=", result.Url);
        Assert.Equal(1, authentication.SignOutCount);
    }

    [Fact]
    public async Task Tampered_reauthentication_marker_is_ignored()
    {
        var url = AuthorizeUrl($"prompt={OidcPromptValues.Login}")
            + $"&{AuthorizeController.ReauthenticationParameterName}=forged";
        var controller = CreateController(Principal(DateTimeOffset.UtcNow), url, out var authentication);

        var result = Assert.IsType<RedirectResult>(await InvokeAsync(controller));

        Assert.StartsWith("/account/login?returnUrl=", result.Url);
        Assert.Equal(1, authentication.SignOutCount);
        // The forged value is replaced by a freshly protected marker.
        Assert.DoesNotContain("forged", ExtractReturnUrl(result.Url));
    }

    [Fact]
    public async Task Max_age_zero_terminates_after_one_reauthentication()
    {
        var first = CreateController(Principal(DateTimeOffset.UtcNow.AddSeconds(-30)), AuthorizeUrl("max_age=0"), out var firstAuthentication);
        var returnUrl = ExtractReturnUrl(Assert.IsType<RedirectResult>(await InvokeAsync(first)).Url);
        Assert.Equal(1, firstAuthentication.SignOutCount);
        var loggedInAt = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds());

        // Cross at least one whole-second boundary so max_age=0 alone can no longer be satisfied.
        await Task.Delay(TimeSpan.FromMilliseconds(1100));

        var withoutMarker = CreateController(
            Principal(loggedInAt),
            AuthorizeUrl("max_age=0"),
            out _,
            browser: new TestBrowser());
        Assert.StartsWith("/account/login?returnUrl=", Assert.IsType<RedirectResult>(await InvokeAsync(withoutMarker)).Url);

        var withMarker = CreateController(Principal(loggedInAt), returnUrl, out var authentication);
        var callback = Assert.IsType<RedirectResult>(await InvokeAsync(withMarker));
        Assert.StartsWith(RedirectUri, callback.Url);
        Assert.Equal(0, authentication.SignOutCount);
    }

    [Fact]
    public async Task Max_age_is_compared_in_whole_seconds()
    {
        var controller = CreateController(Principal(DateTimeOffset.UtcNow.AddSeconds(-3)), AuthorizeUrl("max_age=5"), out var authentication);

        var callback = Assert.IsType<RedirectResult>(await InvokeAsync(controller));

        Assert.StartsWith(RedirectUri, callback.Url);
        Assert.Equal(0, authentication.SignOutCount);
    }

    [Fact]
    public async Task Prompt_none_with_expired_max_age_returns_login_required()
    {
        var controller = CreateController(
            Principal(DateTimeOffset.UtcNow.AddMinutes(-10)),
            AuthorizeUrl($"prompt={OidcPromptValues.None}&max_age=60"),
            out var authentication);

        var callback = Assert.IsType<RedirectResult>(await InvokeAsync(controller));

        Assert.Equal("login_required", QueryHelpers.ParseQuery(new Uri(callback.Url).Query)["error"].ToString());
        Assert.Equal(0, authentication.SignOutCount);
    }

    [Fact]
    public async Task Consent_survives_a_new_login_marker_when_max_age_expires()
    {
        var store = new InMemoryConsentStore();
        var path = AuthorizeUrl("prompt=consent&max_age=300");
        var start = CreateController(Principal(DateTimeOffset.UtcNow.AddMinutes(-2)), path, out _, consentStore: store);
        var consent = Assert.IsType<RedirectResult>(await InvokeAsync(start));
        var id = QueryHelpers.ParseQuery(new Uri("https://issuer.example" + consent.Url).Query)["id"].ToString();
        Assert.True(await store.ApproveRequestAsync(id, user.Id, false, default));
        var callback = "/connect/authorize" + store.GetRequest(id).Query + $"&{AuthorizeController.ConsentParameterName}={id}";
        var stale = CreateController(Principal(DateTimeOffset.UtcNow.AddMinutes(-6)), callback, out _, consentStore: store);
        var afterLogin = ExtractReturnUrl(Assert.IsType<RedirectResult>(await InvokeAsync(stale)).Url);
        var fresh = CreateController(Principal(DateTimeOffset.UtcNow), afterLogin, out _, consentStore: store);
        var response = Assert.IsType<RedirectResult>(await InvokeAsync(fresh));
        Assert.Equal("code-123", QueryHelpers.ParseQuery(new Uri(response.Url).Query)["code"].ToString());
    }

    [Fact]
    public async Task Consent_round_trip_preserves_the_browser_binding_and_consumes_the_marker_once()
    {
        var first = CreateController(
            Principal(DateTimeOffset.UtcNow.AddHours(-1)),
            AuthorizeUrl($"prompt={OidcPromptValues.Login}%20{OidcPromptValues.Consent}"),
            out _);
        var returnUrl = ExtractReturnUrl(Assert.IsType<RedirectResult>(await InvokeAsync(first)).Url);

        var store = new InMemoryConsentStore();
        var freshSession = Principal(DateTimeOffset.UtcNow);
        var second = CreateController(freshSession, returnUrl, out _, consentStore: store);
        var consent = Assert.IsType<RedirectResult>(await InvokeAsync(second));

        Assert.StartsWith("/consent?", consent.Url);
        var consentQuery = QueryHelpers.ParseQuery(new Uri("https://issuer.example" + consent.Url).Query);
        var consentId = consentQuery["id"].ToString();
        var savedRequest = store.GetRequest(consentId);
        Assert.True(await store.ApproveRequestAsync(consentId, user.Id, false, CancellationToken.None));
        var savedQuery = QueryHelpers.ParseQuery(savedRequest.Query);
        Assert.False(string.IsNullOrWhiteSpace(savedQuery[AuthorizeController.ReauthenticationParameterName]));

        var callbackPath = savedRequest.Query
            + $"&{AuthorizeController.ConsentParameterName}={Uri.EscapeDataString(consentId)}";
        var callback = CreateController(freshSession, callbackPath, out _, consentStore: store);
        var authorizationResponse = Assert.IsType<RedirectResult>(await InvokeAsync(callback));

        Assert.Equal(
            "code-123",
            QueryHelpers.ParseQuery(new Uri(authorizationResponse.Url).Query)["code"].ToString());
    }

    [Fact]
    public async Task Existing_session_of_a_policy_blocked_user_receives_access_denied()
    {
        var policy = new TestSecurityPolicy();
        policy.BlockedUsers.Add(user.Id);
        var controller = CreateController(Principal(DateTimeOffset.UtcNow), AuthorizeUrl(null), out _, policy);

        var callback = Assert.IsType<RedirectResult>(await InvokeAsync(controller));

        var query = QueryHelpers.ParseQuery(new Uri(callback.Url).Query);
        Assert.StartsWith(RedirectUri, callback.Url);
        Assert.Equal("access_denied", query["error"].ToString());
        Assert.Equal("state-1", query["state"].ToString());
    }

    private static string AuthorizeUrl(string? extra)
    {
        var url = $"/connect/authorize?response_type={OAuthResponseTypes.Code}&client_id=web-client"
            + $"&redirect_uri={Uri.EscapeDataString(RedirectUri)}&scope={OidcScopes.OpenId}&state=state-1";
        return string.IsNullOrEmpty(extra) ? url : url + "&" + extra;
    }

    private ClaimsPrincipal Principal(
        DateTimeOffset authenticatedAt,
        Guid? sessionId = null,
        DateTimeOffset? ssoSessionCreatedAt = null)
    {
        var resolvedSessionId = sessionId ?? Guid.NewGuid();
        reauthenticationStore.RegisterSession(
            user.Id,
            resolvedSessionId,
            ssoSessionCreatedAt ?? DateTimeOffset.UtcNow);
        return new(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.NameIdentifier, user.Id.ToString()),
            new Claim("auth_time", authenticatedAt.ToUnixTimeSeconds().ToString()),
            new Claim("sid", resolvedSessionId.ToString()),
        ], AppWebModule.AuthenticationScheme));
    }

    private AuthorizeController CreateController(
        ClaimsPrincipal principal,
        string pathAndQuery,
        out RecordingSignOutAuthenticationService authentication,
        TestSecurityPolicy? policy = null,
        IConsentStore? consentStore = null,
        IAuthorizationReauthenticationStore? store = null,
        TestBrowser? browser = null,
        NexusAuthSecurityOptions? securityOptions = null)
    {
        authentication = new RecordingSignOutAuthenticationService();
        var resolvedBrowser = browser ?? this.browser;
        var services = new ServiceCollection()
            .AddSingleton<IAuthenticationService>(authentication)
            .BuildServiceProvider();
        var context = new DefaultHttpContext { RequestServices = services, User = principal };
        context.Items[typeof(TestBrowser)] = resolvedBrowser;
        resolvedBrowser.Send(context);
        var uri = new Uri("https://issuer.example" + pathAndQuery);
        context.Request.Path = uri.AbsolutePath;
        context.Request.QueryString = new QueryString(uri.Query);

        var authorizationService = HardeningProxy.Create<IAuthorizationService>((method, _) => method.Name switch
        {
            nameof(IAuthorizationService.GenerateCodeAsync) => "code-123",
            nameof(IAuthorizationService.ParseRequestedClaims) => OidcRequestedClaims.Empty,
            _ => null,
        });
        var users = HardeningProxy.Create<IUserService>((method, args) =>
            method.Name == nameof(IUserService.FindByIdAsync) && (Guid)args![0]! == user.Id ? user : null);
        var controller = new AuthorizeController(
            authorizationService,
            HardeningClientServices.AcceptingAuthorizeRequests(),
            dataProtection,
            users,
            (policy ?? new TestSecurityPolicy()).Service,
            consentStore: consentStore,
            reauthenticationStore: store ?? reauthenticationStore,
            securityOptions: Options.Create(
                securityOptions ?? new NexusAuthSecurityOptions()));
        controller.ControllerContext = new ControllerContext { HttpContext = context };
        return controller;
    }

    private static async Task<IActionResult> InvokeAsync(AuthorizeController controller)
    {
        var query = controller.Request.Query;
        string? Value(string key) => query.TryGetValue(key, out var value) ? value.ToString() : null;
        var result = await controller.Authorize(
            Value("response_type"),
            Value("client_id"),
            Value("redirect_uri"),
            Value("scope"),
            Value("state"),
            Value("nonce"),
            Value("prompt"),
            int.TryParse(Value("max_age"), out var maxAge) ? maxAge : null,
            Value("response_mode"),
            Value("claims"),
            Value("code_challenge"),
            Value("code_challenge_method"));
        if (controller.HttpContext.Items[typeof(TestBrowser)] is TestBrowser browser)
            browser.Receive(controller.HttpContext);
        return result;
    }

    private static string ExtractReturnUrl(string loginRedirect)
    {
        Assert.StartsWith("/account/login?returnUrl=", loginRedirect);
        var returnUrl = QueryHelpers.ParseQuery(new Uri("https://issuer.example" + loginRedirect).Query)["returnUrl"].ToString();
        Assert.StartsWith("/connect/authorize?", returnUrl);
        return returnUrl;
    }

    private sealed class InMemoryAuthorizationReauthenticationStore
        : IAuthorizationReauthenticationStore
    {
        private readonly object gate = new();
        private readonly Dictionary<string, StoredReauthenticationRequest> requests =
            new(StringComparer.Ordinal);
        private readonly Dictionary<Guid, StoredSsoSession> sessions = [];
        private int nextId;

        public DateTimeOffset LatestCreatedAt { get; private set; }

        public void RegisterSession(
            Guid userId,
            Guid sessionId,
            DateTimeOffset createdAt)
        {
            lock (gate)
            {
                sessions[sessionId] = new StoredSsoSession(
                    userId,
                    createdAt,
                    DateTimeOffset.UtcNow.AddHours(1));
            }
        }

        public Task<AuthorizationReauthenticationRequestCreationResult> CreateRequestAsync(
            string authorizationRequest,
            CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            lock (gate)
            {
                var id = $"reauth-{++nextId}";
                var createdAt = DateTimeOffset.UtcNow;
                var creation = AuthorizationReauthenticationRequest.Create(
                    authorizationRequest,
                    createdAt);
                requests.Add(id, new StoredReauthenticationRequest(
                    authorizationRequest,
                    AuthorizationReauthenticationRequest.HashIdentifier(
                        creation.RawBrowserBindingToken),
                    createdAt,
                    createdAt.Add(AuthorizationReauthenticationRequest.Lifetime)));
                LatestCreatedAt = createdAt;
                return Task.FromResult(new AuthorizationReauthenticationRequestCreationResult(
                    creation.Entity,
                    id,
                    creation.RawBrowserBindingToken));
            }
        }

        public Task<bool> TryBindSessionAsync(
            string requestId,
            string authorizationRequest,
            Guid userId,
            Guid sessionId,
            string browserBindingToken,
            CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            lock (gate)
            {
                if (!requests.TryGetValue(requestId, out var request)
                    || request.ConsumedAt.HasValue
                    || request.ExpiresAt <= DateTimeOffset.UtcNow
                    || !string.Equals(
                        request.AuthorizationRequest,
                        authorizationRequest,
                        StringComparison.Ordinal)
                    || !string.Equals(
                        request.BrowserBindingHash,
                        AuthorizationReauthenticationRequest.HashIdentifier(browserBindingToken),
                        StringComparison.Ordinal)
                    || !HasNewActiveSession(request, userId, sessionId))
                {
                    return Task.FromResult(false);
                }

                if (!request.UserId.HasValue)
                {
                    request.UserId = userId;
                    request.SessionId = sessionId;
                    request.BoundAt = DateTimeOffset.UtcNow;
                    return Task.FromResult(true);
                }

                return Task.FromResult(
                    request.UserId == userId
                    && request.SessionId == sessionId);
            }
        }

        public Task<bool> ConsumeAsync(
            string requestId,
            string authorizationRequest,
            Guid userId,
            Guid sessionId,
            string browserBindingToken,
            CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            lock (gate)
            {
                if (!requests.TryGetValue(requestId, out var request)
                    || request.ConsumedAt.HasValue
                    || request.ExpiresAt <= DateTimeOffset.UtcNow
                    || request.UserId != userId
                    || request.SessionId != sessionId
                    || !string.Equals(
                        request.BrowserBindingHash,
                        AuthorizationReauthenticationRequest.HashIdentifier(browserBindingToken),
                        StringComparison.Ordinal)
                    || !HasNewActiveSession(request, userId, sessionId)
                    || !string.Equals(
                        request.AuthorizationRequest,
                        authorizationRequest,
                        StringComparison.Ordinal))
                {
                    return Task.FromResult(false);
                }

                request.ConsumedAt = DateTimeOffset.UtcNow;
                return Task.FromResult(true);
            }
        }

        private bool HasNewActiveSession(
            StoredReauthenticationRequest request,
            Guid userId,
            Guid sessionId)
        {
            return sessions.TryGetValue(sessionId, out var session)
                && session.UserId == userId
                && session.CreatedAt > request.CreatedAt
                && session.RevokedAt is null
                && session.ExpiresAt > DateTimeOffset.UtcNow;
        }

        private sealed class StoredReauthenticationRequest(
            string authorizationRequest,
            string browserBindingHash,
            DateTimeOffset createdAt,
            DateTimeOffset expiresAt)
        {
            public string AuthorizationRequest { get; } = authorizationRequest;

            public string BrowserBindingHash { get; } = browserBindingHash;

            public DateTimeOffset CreatedAt { get; } = createdAt;

            public DateTimeOffset ExpiresAt { get; } = expiresAt;

            public Guid? UserId { get; set; }

            public Guid? SessionId { get; set; }

            public DateTimeOffset? BoundAt { get; set; }

            public DateTimeOffset? ConsumedAt { get; set; }
        }

        private sealed record StoredSsoSession(
            Guid UserId,
            DateTimeOffset CreatedAt,
            DateTimeOffset ExpiresAt,
            DateTimeOffset? RevokedAt = null);
    }

    private sealed class TestBrowser
    {
        private readonly Dictionary<string, string> cookies = new(StringComparer.Ordinal);

        public void Send(HttpContext context)
        {
            if (cookies.Count > 0)
            {
                context.Request.Headers.Cookie = string.Join(
                    "; ",
                    cookies.Select(pair => $"{pair.Key}={pair.Value}"));
            }
        }

        public void Receive(HttpContext context)
        {
            var values = context.Response.Headers.SetCookie;
            foreach (var value in values)
            {
                var cookie = SetCookieHeaderValue.Parse(value);
                var name = cookie.Name.ToString();
                if (cookie.Expires.HasValue && cookie.Expires.Value <= DateTimeOffset.UtcNow
                    || cookie.MaxAge.HasValue && cookie.MaxAge.Value <= TimeSpan.Zero)
                {
                    cookies.Remove(name);
                }
                else
                {
                    cookies[name] = cookie.Value.ToString();
                }
            }
        }
    }

    public sealed class SharedUser
    {
        public User User { get; } = User.Create($"reauth-{Guid.NewGuid():N}", "Test-password-123!", "Reauth User");
    }
}
