using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Extensions;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Primitives;
using Microsoft.Extensions.Options;
using NexusAuth.Application.Services;
using NexusAuth.Domain.Entities;
using NexusAuth.Domain.Repositories;
using NexusAuth.Shared.OAuth;

namespace NexusAuth.Host.Controllers;

[ApiController]
public class AuthorizeController(
    IAuthorizationService authorizationService,
    IClientService clientService,
    IDataProtectionProvider? dataProtectionProvider = null,
    IUserService? userService = null,
    ISecurityPolicyService? securityPolicyService = null,
    IOptions<JwtOptions>? jwtOptions = null,
    IConsentStore? consentStore = null,
    IAuthorizationReauthenticationStore? reauthenticationStore = null,
    IOptions<NexusAuthSecurityOptions>? securityOptions = null)
    : ControllerBase
{
    /// <summary>
    /// 中文注释：强制重新认证（prompt=login / max_age 超时）时附加到 returnUrl 的内部参数。
    /// 值是服务端一次性事务的高熵标识；事务绑定授权请求与登录后的 SSO 会话。
    /// </summary>
    public const string ReauthenticationParameterName = "nexusauth_reauth";
    public const string ConsentParameterName = "nexusauth_consent";

    private const string ReauthenticationProtectorPurpose = "NexusAuth.Authorize.Reauthentication.v2";
    private const string ReauthenticationCookieNamePrefix = "NexusAuth.Reauthentication.";
    private const string ReauthenticationCookiePath = "/connect/authorize";

    private readonly IDataProtector _reauthenticationProtector =
        (dataProtectionProvider ?? new EphemeralDataProtectionProvider())
            .CreateProtector(ReauthenticationProtectorPurpose);
    private readonly CookieSecurePolicy _reauthenticationCookieSecurePolicy =
        AppWebModule.ResolveCookieSecurePolicy(
            (securityOptions ?? Options.Create(new NexusAuthSecurityOptions())).Value);

    /// <summary>
    /// OAuth2.0 Authorization Endpoint.
    /// Supports response_type=code (Authorization Code flow with optional PKCE).
    /// 
    /// If the user is already authenticated (via cookie), the authorization code is issued
    /// immediately and the user is redirected back to the client — no login page shown.
    /// 
    /// If the user is NOT authenticated, they are redirected to /account/login with the
    /// current URL as returnUrl. After login, they are redirected back here with a valid cookie.
    /// </summary>
    /// <summary>
    /// OAuth2/OIDC 授权端点，负责校验请求并签发 authorization code。
    /// 主要流程：
    /// 1. 校验 client_id / redirect_uri / scope / PKCE
    /// 2. 检查当前浏览器是否已登录
    /// 3. 必要时跳转登录页或 consent 页
    /// 4. 登录成功后签发 authorization code 并重定向回客户端
    /// 主要调用方：
    /// - Demo.Bff
    /// - Demo.Bff.ClientSecret
    /// - 任意标准 OIDC Web Client
    /// </summary>
    /// <exception cref="ArgumentNullException"></exception>
    [HttpGet("/connect/authorize")]
    public async Task<IActionResult> Authorize(
        [FromQuery(Name = "response_type")] string? responseType,
        [FromQuery(Name = "client_id")] string? clientId,
        [FromQuery(Name = "redirect_uri")] string? redirectUri,
        [FromQuery] string? scope,
        [FromQuery] string? state = null,
        [FromQuery] string? nonce = null,
        [FromQuery] string? prompt = null,
        [FromQuery(Name = "max_age")] int? maxAge = null,
        [FromQuery(Name = "response_mode")] string? responseMode = null,
        [FromQuery] string? claims = null,
        [FromQuery(Name = "code_challenge")] string? codeChallenge = null,
        [FromQuery(Name = "code_challenge_method")] string? codeChallengeMethod = null,
        CancellationToken ct = default)
    {
        // RFC 6749 §3.1: parameters MUST NOT be repeated. Binding keeps only the
        // first value, while the consent page renders every value, so a repeated
        // client_id or scope could show one thing and authorize another.
        var repeatedParameter = Request.Query.FirstOrDefault(parameter => parameter.Value.Count > 1).Key;
        if (repeatedParameter is "client_id" or "redirect_uri")
            return AuthorizationError("invalid_request", $"{repeatedParameter} must not be included more than once.");

        if (string.IsNullOrWhiteSpace(clientId))
            return AuthorizationError("invalid_request", "client_id is required.");

        if (string.IsNullOrWhiteSpace(redirectUri))
            return AuthorizationError("invalid_request", "redirect_uri is required.");

        // Establish the trusted callback boundary before any redirect. Invalid client or
        // redirect_uri requests are always handled locally and never become open redirects.
        var redirectValidation = await clientService.ValidateClientRedirectUriAsync(clientId, redirectUri, ct);

        if (!redirectValidation.IsSuccess)
        {
            return AuthorizationError(
                redirectValidation.ErrorCode ?? "invalid_request",
                redirectValidation.Error ?? "The authorization request is invalid.");
        }

        var normalizedResponseMode = ResolveResponseMode(responseMode);
        if (normalizedResponseMode is null)
        {
            return AuthorizationError(
                redirectUri,
                OAuthResponseModes.Query,
                "invalid_request",
                "response_mode must be query or form_post.",
                state);
        }

        if (Request.Query.ContainsKey("request") || Request.Query.ContainsKey("request_uri"))
        {
            return AuthorizationError(
                redirectUri,
                normalizedResponseMode,
                Request.Query.ContainsKey("request_uri") ? "request_uri_not_supported" : "request_not_supported",
                "Request objects and request_uri are not supported.",
                state);
        }

        if (repeatedParameter is not null)
        {
            return AuthorizationError(
                redirectUri,
                normalizedResponseMode,
                "invalid_request",
                $"{repeatedParameter} must not be included more than once.",
                state);
        }

        if (string.IsNullOrWhiteSpace(responseType))
        {
            return AuthorizationError(
                redirectUri,
                normalizedResponseMode,
                "invalid_request",
                "response_type is required.",
                state);
        }

        if (!string.Equals(responseType, OAuthResponseTypes.Code, StringComparison.Ordinal))
        {
            return AuthorizationError(
                redirectUri,
                normalizedResponseMode,
                "unsupported_response_type",
                "Only 'code' response type is supported.",
                state);
        }

        var clientValidation = await clientService.ValidateClientForAuthorizationAsync(
            clientId,
            redirectUri,
            OAuthGrantTypes.AuthorizationCode,
            codeChallenge,
            codeChallengeMethod,
            ct);

        if (!clientValidation.IsSuccess)
        {
            return AuthorizationError(
                redirectUri,
                normalizedResponseMode,
                clientValidation.ErrorCode ?? "invalid_request",
                clientValidation.Error ?? "The authorization request is invalid.",
                state);
        }

        if (string.IsNullOrWhiteSpace(scope))
        {
            return AuthorizationError(
                redirectUri,
                normalizedResponseMode,
                "invalid_request",
                "scope is required.",
                state);
        }

        var scopeValidation = await clientService.ValidateScopesAsync(clientId, scope, allowIdentityScopes: true, ct);
        if (!scopeValidation.IsSuccess)
        {
            if (string.Equals(scopeValidation.ErrorCode, "invalid_client", StringComparison.Ordinal))
                return AuthorizationError("invalid_client", scopeValidation.Error ?? "Client not found or inactive.");

            return AuthorizationError(
                redirectUri,
                normalizedResponseMode,
                scopeValidation.ErrorCode ?? "invalid_scope",
                scopeValidation.Error ?? "The requested scope is invalid.",
                state);
        }

        var promptValues = ParsePrompt(prompt);
        var unsupportedPrompt = promptValues.FirstOrDefault(value =>
            !value.Equals(OidcPromptValues.None, StringComparison.Ordinal)
            && !value.Equals(OidcPromptValues.Login, StringComparison.Ordinal)
            && !value.Equals(OidcPromptValues.Consent, StringComparison.Ordinal));
        if (unsupportedPrompt is not null)
        {
            return AuthorizationError(
                redirectUri,
                normalizedResponseMode,
                "invalid_request",
                $"Unsupported prompt value '{unsupportedPrompt}'.",
                state);
        }

        if (maxAge is < 0)
        {
            return AuthorizationError(
                redirectUri,
                normalizedResponseMode,
                "invalid_request",
                "max_age must not be negative.",
                state);
        }

        if (!string.IsNullOrWhiteSpace(claims))
        {
            try
            {
                // 中文注释：OIDC claims 参数允许客户端声明希望返回哪些 claim，这里先做格式校验。
                authorizationService.ParseRequestedClaims(claims);
            }
            catch (InvalidOperationException ex)
            {
                return AuthorizationError(redirectUri, normalizedResponseMode, "invalid_request", ex.Message, state);
            }
        }

        if (promptValues.Contains(OidcPromptValues.None, StringComparer.Ordinal) && promptValues.Count > 1)
        {
            return AuthorizationError(
                redirectUri,
                normalizedResponseMode,
                "invalid_request",
                "prompt=none cannot be combined with other prompt values.",
                state);
        }

        // Check if user is already authenticated via cookie
        if (User.Identity?.IsAuthenticated != true)
        {
            if (promptValues.Contains(OidcPromptValues.None, StringComparer.Ordinal))
            {
                return AuthorizationError(
                    redirectUri,
                    normalizedResponseMode,
                    "login_required",
                    "User authentication is required.",
                    state);
            }

            // Not logged in — redirect to login page with returnUrl (must be relative for Url.IsLocalUrl)
            // 中文注释：未登录时接下来的登录本身就是一次全新认证；为当前授权事务创建一份
            // 服务端一次性标记，登录回来后绑定新会话，避免 prompt=login / max_age 循环登录。
            if (reauthenticationStore is null
                && (promptValues.Contains(OidcPromptValues.Login, StringComparer.Ordinal) || maxAge.HasValue))
            {
                return AuthorizationError(
                    "server_error",
                    "Reauthentication is unavailable.");
            }

            var returnUrl = promptValues.Contains(OidcPromptValues.Login, StringComparer.Ordinal) || maxAge.HasValue
                ? BuildCurrentReturnUrl(await CreateReauthenticationMarkerAsync(ct))
                : Request.GetEncodedPathAndQuery();
            return Redirect($"/account/login?returnUrl={Uri.EscapeDataString(returnUrl)}");
        }

        var authenticatedAt = GetAuthenticatedAt();
        var reauthenticationMarker = Request.Query[ReauthenticationParameterName].ToString();
        var reauthenticationRequestId = UnprotectReauthenticationMarker(reauthenticationMarker);
        var userIdClaim = User.FindFirst(ClaimTypes.NameIdentifier)?.Value;
        var sessionIdClaim = User.FindFirst("sid")?.Value;
        var userId = Guid.TryParse(userIdClaim, out var parsedUserId) ? parsedUserId : (Guid?)null;
        var sessionId = Guid.TryParse(sessionIdClaim, out var parsedSessionId) ? parsedSessionId : (Guid?)null;
        var authorizationRequest = GetAuthorizationRequestFingerprint();
        var browserBindingToken = TryGetReauthenticationBrowserBinding(reauthenticationRequestId);
        var reauthenticated = reauthenticationStore is not null
            && reauthenticationRequestId is not null
            && authenticatedAt.HasValue
            && userId.HasValue
            && sessionId.HasValue
            && browserBindingToken is not null
            && await reauthenticationStore.TryBindSessionAsync(
                reauthenticationRequestId,
                authorizationRequest,
                userId.Value,
                sessionId.Value,
                browserBindingToken,
                ct);

        if (promptValues.Contains(OidcPromptValues.Login, StringComparer.Ordinal) && !reauthenticated)
        {
            // 中文注释：prompt=login 要求强制用户重新登录，即使当前已经有 Cookie 会话。
            // 登录回来后携带绑定当前授权请求的一次性标记，且只允许同一 SSO 会话消费。
            return await ForceReauthenticationAsync(ct);
        }

        if (maxAge.HasValue && !reauthenticated && !IsWithinMaxAge(authenticatedAt, maxAge.Value))
        {
            if (promptValues.Contains(OidcPromptValues.None, StringComparer.Ordinal))
            {
                return AuthorizationError(
                    redirectUri,
                    normalizedResponseMode,
                    "login_required",
                    "The current session is too old for max_age.",
                    state);
            }

            return await ForceReauthenticationAsync(ct);
        }

        // User is authenticated — extract user ID from cookie claims
        if (!userId.HasValue)
            return AuthorizationError("server_error", "Unable to identify the authenticated user.");

        if (!await IsUserAllowedAsync(userId.Value, ct))
        {
            // 中文注释：已有 Cookie 会话的用户也要满足当前的账号状态与安全策略（黑/白名单）。
            return AuthorizationError(
                redirectUri,
                normalizedResponseMode,
                "access_denied",
                "The user account is not allowed to authorize this client.",
                state);
        }

        var consentId = Request.Query[ConsentParameterName].ToString();
        var hasOfflineAccess = scopeValidation.NormalizedScope!
            .Split(' ', StringSplitOptions.RemoveEmptyEntries)
            .Contains(OidcScopes.OfflineAccess, StringComparer.Ordinal);
        var requiresConsent = clientValidation.Client?.RequireConsent == true || hasOfflineAccess;
        var forceConsent = promptValues.Contains(OidcPromptValues.Consent, StringComparer.Ordinal) || hasOfflineAccess;
        var originalQuery = QueryString.Create(Request.Query
            .Where(pair => !string.Equals(pair.Key, ConsentParameterName, StringComparison.Ordinal))
            .SelectMany(pair => pair.Value.Select(value => new KeyValuePair<string, string?>(pair.Key, value)))).Value ?? "";

        if (!string.IsNullOrWhiteSpace(consentId))
        {
            if (consentStore is null || Request.Query[ConsentParameterName].Count != 1)
                return AuthorizationError(redirectUri, normalizedResponseMode, "invalid_request", "Invalid consent request.", state);

            var pending = await consentStore.GetRequestAsync(consentId, userId.Value, ct);
            if (pending is null || !MatchesConsent(pending.Query, originalQuery))
                return AuthorizationError(redirectUri, normalizedResponseMode, "invalid_request", "Invalid consent request.", state);

            var approved = await consentStore.ConsumeApprovedRequestAsync(consentId, userId.Value, ct);
            if (approved is null || !MatchesConsent(approved.Query, originalQuery))
                return AuthorizationError(redirectUri, normalizedResponseMode, "invalid_request", "Consent has expired or was already used.", state);

            if (approved.Remember)
                await consentStore.SaveGrantAsync(userId.Value, clientId, scopeValidation.NormalizedScope!, claims, ct);
        }
        else if (requiresConsent || forceConsent)
        {
            if (consentStore is null)
                return AuthorizationError(redirectUri, normalizedResponseMode, "server_error", "Consent is unavailable.", state);

            var previouslyGranted = !forceConsent && await consentStore.HasGrantAsync(
                userId.Value, clientId, scopeValidation.NormalizedScope!, claims, ct);
            if (!previouslyGranted)
            {
                if (promptValues.Contains(OidcPromptValues.None, StringComparer.Ordinal))
                    return AuthorizationError(redirectUri, normalizedResponseMode, "consent_required", "User consent is required.", state);

                string requestId;
                try
                {
                    requestId = await consentStore.CreateRequestAsync(userId.Value, originalQuery, ct);
                }
                catch (ConsentCapacityExceededException)
                {
                    return AuthorizationError(redirectUri, normalizedResponseMode, "temporarily_unavailable", "Too many pending consent requests.", state);
                }
                return Redirect(Microsoft.AspNetCore.WebUtilities.QueryHelpers.AddQueryString("/consent", "id", requestId));
            }
        }

        if (reauthenticated
            && (reauthenticationStore is null
                || sessionId is null
                || reauthenticationRequestId is null
                || !await reauthenticationStore.ConsumeAsync(
                    reauthenticationRequestId,
                    authorizationRequest,
                    userId.Value,
                    sessionId.Value,
                    browserBindingToken!,
                    ct)))
        {
            if (promptValues.Contains(OidcPromptValues.None, StringComparer.Ordinal))
            {
                return AuthorizationError(
                    redirectUri,
                    normalizedResponseMode,
                    "login_required",
                    "Reauthentication has expired or was already used.",
                    state);
            }

            return await ForceReauthenticationAsync(ct);
        }

        if (reauthenticated)
            ClearReauthenticationCookie(reauthenticationRequestId!);

        // Generate authorization code
        string code;
        try
        {
            code = await authorizationService.GenerateCodeAsync(
                userId.Value,
                clientId,
                redirectUri,
                scopeValidation.NormalizedScope!,
                codeChallenge,
                codeChallengeMethod,
                nonce,
                claims,
                authenticatedAt,
                User.FindFirst("acr")?.Value,
                User.FindFirst("amr")?.Value,
                ct);
        }
        catch (InvalidOperationException)
        {
            // Scope and claims were validated above. A concurrent client change can still
            // invalidate them between validation and persistence; return an OAuth error
            // instead of leaking a framework 500 response.
            return AuthorizationError(
                redirectUri,
                normalizedResponseMode,
                "invalid_scope",
                "The requested scope is no longer valid.",
                state);
        }

        var parameters = new Dictionary<string, string?>
        {
            ["code"] = code,
            ["state"] = state,
        };

        return BuildAuthorizationResponse(redirectUri, normalizedResponseMode, parameters);
    }

    private DateTimeOffset? GetAuthenticatedAt()
    {
        var authTimeClaim = User.FindFirst("auth_time")?.Value;
        if (long.TryParse(authTimeClaim, out var unixTimeSeconds))
            return DateTimeOffset.FromUnixTimeSeconds(unixTimeSeconds);

        return null;
    }

    /// <summary>
    /// 中文注释：auth_time 只精确到秒，按整秒比较 max_age（OIDC Core §3.1.2.1）。
    /// </summary>
    private static bool IsWithinMaxAge(DateTimeOffset? authenticatedAt, int maxAge)
    {
        if (!authenticatedAt.HasValue)
            return false;

        var elapsedSeconds = DateTimeOffset.UtcNow.ToUnixTimeSeconds() - authenticatedAt.Value.ToUnixTimeSeconds();
        return elapsedSeconds <= maxAge;
    }

    private async Task<IActionResult> ForceReauthenticationAsync(CancellationToken ct)
    {
        if (reauthenticationStore is null)
            return AuthorizationError("server_error", "Reauthentication is unavailable.");

        var marker = await CreateReauthenticationMarkerAsync(ct);
        await HttpContext.SignOutAsync(AppWebModule.AuthenticationScheme);

        var returnUrl = BuildCurrentReturnUrl(marker);
        return Redirect($"/account/login?returnUrl={Uri.EscapeDataString(returnUrl)}");
    }

    private async Task<string> CreateReauthenticationMarkerAsync(CancellationToken ct)
    {
        if (reauthenticationStore is null)
            throw new InvalidOperationException("Reauthentication persistence is unavailable.");

        var creation = await reauthenticationStore.CreateRequestAsync(
            GetAuthorizationRequestFingerprint(),
            ct);
        SetReauthenticationCookie(
            creation.RawRequestId,
            creation.RawBrowserBindingToken);
        return _reauthenticationProtector.Protect(creation.RawRequestId);
    }

    private string? UnprotectReauthenticationMarker(string marker)
    {
        if (string.IsNullOrWhiteSpace(marker))
            return null;

        try
        {
            return _reauthenticationProtector.Unprotect(marker);
        }
        catch (CryptographicException)
        {
            return null;
        }
    }

    private string? TryGetReauthenticationBrowserBinding(string? requestId)
    {
        if (requestId is null
            || !Request.Cookies.TryGetValue(
                BuildReauthenticationCookieName(requestId),
                out var protectedBinding))
        {
            return null;
        }

        try
        {
            var payload = _reauthenticationProtector.Unprotect(protectedBinding);
            var separator = payload.IndexOf('.', StringComparison.Ordinal);
            return separator > 0
                && separator < payload.Length - 1
                && string.Equals(payload[..separator], requestId, StringComparison.Ordinal)
                    ? payload[(separator + 1)..]
                    : null;
        }
        catch (CryptographicException)
        {
            return null;
        }
    }

    private void SetReauthenticationCookie(string requestId, string browserBindingToken)
    {
        Response.Cookies.Append(
            BuildReauthenticationCookieName(requestId),
            _reauthenticationProtector.Protect($"{requestId}.{browserBindingToken}"),
            CreateReauthenticationCookieOptions());
    }

    private void ClearReauthenticationCookie(string requestId)
    {
        Response.Cookies.Delete(
            BuildReauthenticationCookieName(requestId),
            CreateReauthenticationCookieOptions());
    }

    private static string BuildReauthenticationCookieName(string requestId) =>
        ReauthenticationCookieNamePrefix
        + AuthorizationReauthenticationRequest.HashIdentifier(requestId);

    private CookieOptions CreateReauthenticationCookieOptions() =>
        new()
        {
            HttpOnly = true,
            IsEssential = true,
            MaxAge = AuthorizationReauthenticationRequest.Lifetime,
            Path = ReauthenticationCookiePath,
            SameSite = SameSiteMode.Lax,
            Secure = _reauthenticationCookieSecurePolicy == CookieSecurePolicy.Always
                || (_reauthenticationCookieSecurePolicy == CookieSecurePolicy.SameAsRequest && Request.IsHttps),
        };

    /// <summary>
    /// Canonicalize the client-controlled authorization parameters. Internal
    /// hand-off parameters are excluded because consent and login append them
    /// without changing the authorization transaction.
    /// </summary>
    private string GetAuthorizationRequestFingerprint() => Fingerprint(Request.Query);

    private static bool MatchesConsent(string savedQuery, string currentQuery) =>
        string.Equals(Fingerprint(Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(savedQuery)),
            Fingerprint(Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(currentQuery)), StringComparison.Ordinal);

    private static string Fingerprint(IEnumerable<KeyValuePair<string, StringValues>> query)
    {
        var parameters = query
            .Where(pair => !string.Equals(pair.Key, ReauthenticationParameterName, StringComparison.Ordinal)
                && !string.Equals(pair.Key, ConsentParameterName, StringComparison.Ordinal))
            .SelectMany(pair => pair.Value.Select(value =>
                new KeyValuePair<string, string?>(pair.Key, value)))
            .OrderBy(pair => pair.Key, StringComparer.Ordinal)
            .ThenBy(pair => pair.Value, StringComparer.Ordinal)
            .ToArray();

        return QueryString.Create(parameters).Value ?? string.Empty;
    }

    /// <summary>
    /// 中文注释：重建当前授权请求的本地 URL，并替换（或移除）内部的重新认证标记参数。
    /// </summary>
    private string BuildCurrentReturnUrl(string? reauthenticationMarker)
    {
        var parameters = Request.Query
            .Where(pair => !string.Equals(pair.Key, ReauthenticationParameterName, StringComparison.Ordinal))
            .ToList();

        if (!string.IsNullOrWhiteSpace(reauthenticationMarker))
            parameters.Add(new KeyValuePair<string, StringValues>(ReauthenticationParameterName, reauthenticationMarker));

        var path = (Request.PathBase + Request.Path).ToString();
        return Microsoft.AspNetCore.WebUtilities.QueryHelpers.AddQueryString(
            string.IsNullOrEmpty(path) ? "/connect/authorize" : path,
            parameters);
    }

    private async Task<bool> IsUserAllowedAsync(Guid userId, CancellationToken ct)
    {
        if (userService is null)
            return true;

        var user = await userService.FindByIdAsync(userId, ct);
        if (user is null || !user.IsActive)
            return false;

        return securityPolicyService?.CheckUser(user).IsSuccess ?? true;
    }

    private static HashSet<string> ParsePrompt(string? prompt)
    {
        return prompt?
            .Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .ToHashSet(StringComparer.Ordinal)
            ?? [];
    }

    private static string? ResolveResponseMode(string? responseMode)
    {
        if (string.IsNullOrWhiteSpace(responseMode)
            || string.Equals(responseMode, OAuthResponseModes.Query, StringComparison.Ordinal))
            return OAuthResponseModes.Query;

        return string.Equals(responseMode, OAuthResponseModes.FormPost, StringComparison.Ordinal)
            ? OAuthResponseModes.FormPost
            : null;
    }

    private IActionResult AuthorizationError(
        string error,
        string description)
    {
        return RedirectToPage("/OAuthError", new
        {
            error,
            error_description = description,
        });
    }

    private IActionResult AuthorizationError(
        string redirectUri,
        string? responseMode,
        string error,
        string description,
        string? state)
    {
        return BuildAuthorizationResponse(
            redirectUri,
            responseMode ?? OAuthResponseModes.Query,
            new Dictionary<string, string?>
            {
                ["error"] = error,
                ["error_description"] = description,
                ["state"] = state,
            });
    }

    private IActionResult BuildAuthorizationResponse(
        string redirectUri,
        string responseMode,
        IReadOnlyDictionary<string, string?> parameters)
    {
        var presentParameters = parameters
            .Where(pair => pair.Value is not null)
            .ToDictionary(pair => pair.Key, pair => (string?)pair.Value, StringComparer.Ordinal);

        if (!string.IsNullOrWhiteSpace(jwtOptions?.Value.Issuer))
            presentParameters["iss"] = jwtOptions.Value.Issuer.TrimEnd('/');

        if (!string.Equals(responseMode, OAuthResponseModes.FormPost, StringComparison.Ordinal))
        {
            var redirectUrl = Microsoft.AspNetCore.WebUtilities.QueryHelpers.AddQueryString(
                redirectUri,
                presentParameters);
            return new RedirectResult(redirectUrl);
        }

        Response.Headers["Cache-Control"] = "no-store";
        Response.Headers["Pragma"] = "no-cache";
        var action = System.Net.WebUtility.HtmlEncode(redirectUri);
        var hiddenInputs = string.Join(
            Environment.NewLine,
            presentParameters.Select(pair =>
                $"<input type=\"hidden\" name=\"{System.Net.WebUtility.HtmlEncode(pair.Key)}\" value=\"{System.Net.WebUtility.HtmlEncode(pair.Value)}\" />"));
        var html = $"<!doctype html><html><head><meta charset=\"utf-8\"><title>Submitting authorization response</title></head><body><form method=\"post\" action=\"{action}\">{hiddenInputs}<noscript><button type=\"submit\">Continue</button></noscript></form><script>document.forms[0].submit();</script></body></html>";
        return new ContentResult
        {
            Content = html,
            ContentType = "text/html; charset=utf-8",
            StatusCode = StatusCodes.Status200OK,
        };
    }

}
