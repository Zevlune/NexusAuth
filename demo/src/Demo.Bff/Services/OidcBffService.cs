using System.IdentityModel.Tokens.Jwt;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Demo.Bff.Models;
using Demo.Bff.Options;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Hosting;
using Microsoft.IdentityModel.Tokens;
using Microsoft.Extensions.Options;
using NexusAuth.Shared.OAuth;

namespace Demo.Bff.Services;

public class OidcBffService
{
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly FrontendOptions _frontendOptions;
    private readonly NexusAuthBffOptions _authOptions;
    private readonly BffJwtOptions _jwtOptions;
    private readonly IWebHostEnvironment _environment;

    public OidcBffService(
        IHttpClientFactory httpClientFactory,
        IOptions<FrontendOptions> frontendOptions,
        IOptions<NexusAuthBffOptions> authOptions,
        IOptions<BffJwtOptions> jwtOptions,
        IWebHostEnvironment environment)
    {
        _httpClientFactory = httpClientFactory;
        _frontendOptions = frontendOptions.Value;
        _authOptions = authOptions.Value;
        _jwtOptions = jwtOptions.Value;
        _environment = environment;
    }

    public string FrontendBaseUrl => _frontendOptions.BaseUrl.TrimEnd('/');

    public string Authority => _authOptions.Authority;

    public string ClientId => _authOptions.ClientId;

    public string? ClientSecret => _authOptions.ClientSecret;

    public string TokenEndpointAuthMethod => _authOptions.TokenEndpointAuthMethod;

    public string RedirectUri => _authOptions.RedirectUri;

    public string PostLogoutRedirectUri => _authOptions.PostLogoutRedirectUri;

    public string Scope => _authOptions.Scope;

    public async Task<DiscoveryDocument> FetchDiscoveryAsync(CancellationToken ct)
    {
        var client = _httpClientFactory.CreateClient();
        var response = await client.GetAsync($"{Authority.TrimEnd('/')}/.well-known/openid-configuration", ct);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<DiscoveryDocument>(cancellationToken: ct)
               ?? throw new InvalidOperationException("Unable to load OpenID Connect discovery document.");
    }

    public string GenerateCodeVerifier()
    {
        var bytes = RandomNumberGenerator.GetBytes(32);
        return Base64UrlEncoder.Encode(bytes);
    }

    public string GenerateCodeChallenge(string codeVerifier)
    {
        var hash = SHA256.HashData(Encoding.ASCII.GetBytes(codeVerifier));
        return Base64UrlEncoder.Encode(hash);
    }

    public PkcePair GeneratePkce()
    {
        var codeVerifier = GenerateCodeVerifier();
        var codeChallenge = GenerateCodeChallenge(codeVerifier);
        return new PkcePair(codeVerifier, codeChallenge);
    }

    public SessionPayload? ReadSession(ClaimsPrincipal principal)
    {
        var payload = principal.FindFirst("session_payload")?.Value;
        return string.IsNullOrWhiteSpace(payload) ? null : JsonSerializer.Deserialize<SessionPayload>(payload);
    }

    public bool IsExpired(SessionPayload session)
    {
        var refreshWindowSeconds = Math.Min(10, Math.Max(session.ExpiresIn / 4, 1));
        return session.IssuedAtUtc.AddSeconds(session.ExpiresIn - refreshWindowSeconds) <= DateTimeOffset.UtcNow;
    }

    /// <summary>
    /// 确保当前 Cookie 会话对应的 access_token 仍然可用。
    /// 如果 access_token 即将过期且存在 refresh_token，则在服务端自动刷新并续签 Cookie。
    /// </summary>
    public async Task<SessionRenewalResult?> EnsureActiveSessionAsync(ClaimsPrincipal principal, CancellationToken ct)
    {
        var session = ReadSession(principal);
        if (session is null)
            return null;

        var sessionSubject = session.User.Sub;
        if (string.IsNullOrWhiteSpace(sessionSubject))
            return null;

        if (!IsExpired(session))
            return SessionRenewalResult.NotRefreshed(session, principal);

        if (string.IsNullOrWhiteSpace(session.RefreshToken))
            return null;

        var discovery = await FetchDiscoveryAsync(ct);
        var client = _httpClientFactory.CreateClient();
        await ApplyClientAuthenticationAsync(client);
        var refreshForm = new Dictionary<string, string>
        {
            ["grant_type"] = OAuthGrantTypes.RefreshToken,
            ["refresh_token"] = session.RefreshToken,
        };
        await AppendClientAuthenticationFormFieldsAsync(refreshForm, discovery.TokenEndpoint, ct);
        var refreshRequest = new FormUrlEncodedContent(refreshForm);

        var response = await client.PostAsync(discovery.TokenEndpoint, refreshRequest, ct);
        if (!response.IsSuccessStatusCode)
            return null;

        using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object
            || !root.TryGetProperty("access_token", out var accessTokenElement)
            || accessTokenElement.ValueKind != JsonValueKind.String
            || string.IsNullOrWhiteSpace(accessTokenElement.GetString()))
        {
            return null;
        }

        var accessToken = accessTokenElement.GetString()!;

        var refreshedIdToken = session.IdToken;
        var hasRefreshedIdToken = root.TryGetProperty("id_token", out var refreshedIdTokenElement);

        if (hasRefreshedIdToken)
        {
            if (refreshedIdTokenElement.ValueKind != JsonValueKind.String
                || string.IsNullOrWhiteSpace(refreshedIdTokenElement.GetString()))
            {
                return null;
            }

            refreshedIdToken = refreshedIdTokenElement.GetString()!;
            ValidatedIdToken validatedRefreshToken;
            try
            {
                validatedRefreshToken = await ValidateIdTokenAsync(
                    discovery,
                    refreshedIdToken,
                    expectedNonce: null,
                    ct);
            }
            catch (Exception ex) when (ex is SecurityTokenException or ArgumentException)
            {
                return null;
            }

            if (!SubjectsMatch(sessionSubject, validatedRefreshToken.Subject))
                return null;
        }

        var refreshedUser = await FetchUserInfoAsync(discovery.UserInfoEndpoint, accessToken, ct);
        if (!SubjectsMatch(sessionSubject, refreshedUser.Sub))
            return null;

        var refreshedRefreshToken = session.RefreshToken;
        if (root.TryGetProperty("refresh_token", out var refreshedRt))
        {
            if (refreshedRt.ValueKind != JsonValueKind.String
                || string.IsNullOrWhiteSpace(refreshedRt.GetString()))
            {
                return null;
            }

            refreshedRefreshToken = refreshedRt.GetString();
        }

        var refreshedExpiresIn = session.ExpiresIn;
        if (root.TryGetProperty("expires_in", out var refreshedExpiresInElement))
        {
            if (refreshedExpiresInElement.ValueKind != JsonValueKind.Number
                || !refreshedExpiresInElement.TryGetInt32(out refreshedExpiresIn)
                || refreshedExpiresIn < 0)
            {
                return null;
            }
        }

        var refreshed = session with
        {
            AccessToken = accessToken,
            RefreshToken = refreshedRefreshToken,
            IdToken = refreshedIdToken,
            ExpiresIn = refreshedExpiresIn,
            IssuedAtUtc = DateTimeOffset.UtcNow,
            User = refreshedUser,
        };

        var claims = new List<Claim>
        {
            new("sub", refreshed.User.Sub ?? string.Empty),
            new("name", refreshed.User.Name ?? refreshed.User.PreferredUsername ?? refreshed.User.Sub ?? "Unknown"),
            new("preferred_username", refreshed.User.PreferredUsername ?? string.Empty),
            new("session_payload", JsonSerializer.Serialize(refreshed)),
        };

        if (!string.IsNullOrWhiteSpace(refreshed.User.Email))
            claims.Add(new("email", refreshed.User.Email));

        var refreshedPrincipal = new ClaimsPrincipal(new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme));

        return SessionRenewalResult.Refreshed(refreshed, refreshedPrincipal);
    }

    public async Task<ValidatedIdToken> ValidateIdTokenAsync(
        DiscoveryDocument discovery,
        string idToken,
        string? expectedNonce,
        CancellationToken ct)
    {
        var client = _httpClientFactory.CreateClient();
        var jwksResponse = await client.GetAsync(discovery.JwksUri, ct);
        jwksResponse.EnsureSuccessStatusCode();

        var jwks = new JsonWebKeySet(await jwksResponse.Content.ReadAsStringAsync(ct));
        var handler = new JwtSecurityTokenHandler
        {
            MapInboundClaims = false,
        };
        var principal = handler.ValidateToken(idToken, new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = _jwtOptions.Issuer,
            ValidateAudience = true,
            ValidAudience = ClientId,
            ValidateIssuerSigningKey = true,
            IssuerSigningKeys = jwks.GetSigningKeys(),
            ValidateLifetime = true,
            ValidAlgorithms = _jwtOptions.ValidAlgorithms,
            ClockSkew = TimeSpan.FromSeconds(30),
        }, out _);

        if (expectedNonce is not null)
        {
            var nonce = principal.FindFirst("nonce")?.Value;
            if (!string.Equals(nonce, expectedNonce, StringComparison.Ordinal))
                throw new SecurityTokenValidationException("OIDC nonce validation failed.");
        }

        var subject = principal.FindFirst(JwtRegisteredClaimNames.Sub)?.Value;
        if (string.IsNullOrWhiteSpace(subject))
            throw new SecurityTokenValidationException("OIDC subject claim is missing.");

        return new ValidatedIdToken(
            subject,
            principal.FindFirst("name")?.Value,
            principal.FindFirst("preferred_username")?.Value);
    }

    public async Task<DemoUserInfo> FetchUserInfoAsync(string userInfoEndpoint, string accessToken, CancellationToken ct)
    {
        var client = _httpClientFactory.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Get, userInfoEndpoint);
        request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", accessToken);
        var response = await client.SendAsync(request, ct);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<DemoUserInfo>(cancellationToken: ct)
               ?? throw new InvalidOperationException("Unable to parse userinfo response.");
    }

    public async Task RevokeIfPresentAsync(string revocationEndpoint, string? token, string tokenTypeHint, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(token))
            return;

        var client = _httpClientFactory.CreateClient();
        await ApplyClientAuthenticationAsync(client);
        var form = new Dictionary<string, string>
        {
            ["token"] = token,
            ["token_type_hint"] = tokenTypeHint,
        };
        await AppendClientAuthenticationFormFieldsAsync(form, revocationEndpoint, ct);

        var request = new FormUrlEncodedContent(form);

        await client.PostAsync(revocationEndpoint, request, ct);
    }

    /// <summary>
    /// 给下游 Token/Revocation 请求附加 client_secret_basic 认证头。
    /// 主要调用方：Web BFF 调 NexusAuth 的后端交换 token 场景。
    /// </summary>
    public Task ApplyClientAuthenticationAsync(HttpClient client, string? clientId = null, string? clientSecret = null)
    {
        if (string.Equals(
            TokenEndpointAuthMethod,
            OAuthClientAuthenticationMethods.PrivateKeyJwt,
            StringComparison.Ordinal))
            return Task.CompletedTask;

        var actualClientId = clientId ?? ClientId;

        var actualClientSecret = clientSecret ?? ClientSecret;
        if (string.IsNullOrWhiteSpace(actualClientSecret))
            throw new InvalidOperationException("ClientSecret is required for client_secret_basic authentication.");

        var credentialBytes = Encoding.UTF8.GetBytes($"{actualClientId}:{actualClientSecret}");
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Basic", Convert.ToBase64String(credentialBytes));
        return Task.CompletedTask;
    }

    /// <summary>
    /// 追加客户端认证字段。
    /// 主要调用方：BFF 向 /connect/token、/connect/revocation 发送表单请求时。
    /// </summary>
    public async Task AppendClientAuthenticationFormFieldsAsync(Dictionary<string, string> form, string endpointAudience, CancellationToken ct)
    {
        if (string.Equals(
            TokenEndpointAuthMethod,
            OAuthClientAuthenticationMethods.PrivateKeyJwt,
            StringComparison.Ordinal))
        {
            form["client_id"] = ClientId;
            var assertion = await BuildClientAssertionAsync(ClientId, endpointAudience, ct);
            form["client_assertion_type"] = OAuthClientAssertionTypes.JwtBearer;
            form["client_assertion"] = assertion;
        }
    }

    /// <summary>
    /// 生成 private_key_jwt 所需的 client_assertion。
    /// 主要调用方：BFF 在 token/revocation 请求前动态签名 JWT。
    /// </summary>
    private async Task<string> BuildClientAssertionAsync(string clientId, string audience, CancellationToken ct)
    {
        var privateKeyPem = await LoadPrivateKeyPemAsync(ct);
        using var rsa = RSA.Create();
        rsa.ImportFromPem(privateKeyPem);
        var keyParameters = rsa.ExportParameters(true);

        var now = DateTimeOffset.UtcNow;
        var credentials = new SigningCredentials(new RsaSecurityKey(keyParameters)
        {
            KeyId = _authOptions.ClientAssertionSigningKid,
        }, _authOptions.ClientAssertionSigningAlg);

        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = clientId,
            Subject = new ClaimsIdentity([
                new Claim(JwtRegisteredClaimNames.Sub, clientId),
                new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString("N")),
            ]),
            Audience = audience,
            NotBefore = now.UtcDateTime,
            IssuedAt = now.UtcDateTime,
            Expires = now.AddMinutes(5).UtcDateTime,
            SigningCredentials = credentials,
        };

        var handler = new JwtSecurityTokenHandler();
        var token = handler.CreateToken(descriptor);
        return handler.WriteToken(token);
    }

    private async Task<string> LoadPrivateKeyPemAsync(CancellationToken ct)
    {
        if (!string.IsNullOrWhiteSpace(_authOptions.ClientAssertionPrivateKeyPem))
            return _authOptions.ClientAssertionPrivateKeyPem;

        if (string.IsNullOrWhiteSpace(_authOptions.ClientAssertionPrivateKeyPath))
            throw new InvalidOperationException("ClientAssertionPrivateKeyPem or ClientAssertionPrivateKeyPath must be configured for private_key_jwt.");

        var configuredPath = _authOptions.ClientAssertionPrivateKeyPath;
        var resolvedPath = ResolvePrivateKeyPath(configuredPath);

        return await File.ReadAllTextAsync(resolvedPath, ct);
    }

    private string ResolvePrivateKeyPath(string configuredPath)
    {
        if (Path.IsPathRooted(configuredPath) && File.Exists(configuredPath))
            return configuredPath;

        var fileName = Path.GetFileName(configuredPath);

        var candidates = new[]
        {
            Path.Combine(_environment.ContentRootPath, configuredPath),
            Path.Combine(AppContext.BaseDirectory, configuredPath),
            Path.Combine(Environment.CurrentDirectory, configuredPath),
            Path.Combine(_environment.ContentRootPath, "keys", fileName),
        };

        foreach (var candidate in candidates)
        {
            var fullPath = Path.GetFullPath(candidate);
            if (File.Exists(fullPath))
                return fullPath;
        }

        throw new FileNotFoundException($"Private key file was not found: {configuredPath}");
    }

    private static bool SubjectsMatch(string? expected, string? actual)
        => !string.IsNullOrWhiteSpace(expected)
           && !string.IsNullOrWhiteSpace(actual)
           && string.Equals(expected, actual, StringComparison.Ordinal);
}

public record PkcePair(string CodeVerifier, string CodeChallenge);

public sealed record SessionRenewalResult(SessionPayload Session, ClaimsPrincipal Principal, bool IsRefreshed)
{
    public static SessionRenewalResult NotRefreshed(SessionPayload session, ClaimsPrincipal principal)
        => new(session, principal, false);

    public static SessionRenewalResult Refreshed(SessionPayload session, ClaimsPrincipal principal)
        => new(session, principal, true);
}
