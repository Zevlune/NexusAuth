using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.IdentityModel.Tokens;

namespace Demo.Bff.Tests;

public enum BffVariant
{
    PrivateKeyJwt,
    ClientSecretBasic,
}

public enum LoginIdentityFailure
{
    WrongIssuer,
    Rs512,
    WrongAudience,
    WrongNonce,
    EmptyIdTokenSubject,
    EmptyUserInfoSubject,
    MismatchedUserInfoSubject,
}

public enum RefreshIdentityFailure
{
    EmptyUserInfoSubject,
    MismatchedUserInfoSubject,
    MismatchedIdTokenSubject,
}

internal sealed class OidcTestProvider : HttpMessageHandler
{
    public const string Authority = "http://oidc.test";
    public const string Audience = "demo-bff-api";
    public const string PrivateKeyClientId = "demo-bff-private-key-test";
    public const string ClientSecretClientId = "demo-bff-client-secret-test";
    public const string ClientSecret = "test-client-secret";
    public const string ClientAssertionSigningAlgorithm = SecurityAlgorithms.RsaSha256;
    public const string ClientAssertionSigningKeyId = "demo-bff-test-assertion-key";

    private const string OriginalSubject = "user-1";
    private const string MismatchedSubject = "user-2";
    private const string AuthorizationCode = "test-authorization-code";
    private const string InitialRefreshToken = "test-refresh-token";
    private const string IdTokenSigningKeyId = "provider-id-token-key";

    private readonly BffVariant variant;
    private readonly RSA idTokenSigningKey = RSA.Create(2048);
    private readonly RSA clientAssertionVerificationKey = RSA.Create();
    private readonly List<string> clientAuthenticationFailures = [];
    private readonly List<string> unexpectedRequests = [];
    private string? loginAccessToken;
    private string? refreshAccessToken;

    public OidcTestProvider(
        BffVariant variant,
        string clientId,
        RSAParameters? clientAssertionPublicKey)
    {
        this.variant = variant;
        ClientId = clientId;

        if (clientAssertionPublicKey is { } publicKey)
            clientAssertionVerificationKey.ImportParameters(publicKey);
    }

    public string ClientId { get; }

    public int InitialExpiresIn { get; set; } = 1;

    public LoginIdentityFailure? LoginFailure { get; set; }

    public RefreshIdentityFailure? RefreshFailure { get; set; }

    public bool RejectRefresh { get; set; }

    public string? ExpectedNonce { get; private set; }

    public string? ExpectedCodeChallenge { get; private set; }

    public string? LastAuthorizationCodeVerifier { get; private set; }

    public int AuthorizationCodeRequests { get; private set; }

    public int RefreshRequests { get; private set; }

    public int RevocationRequests { get; private set; }
    public bool RevocationUnavailable { get; set; }

    public string? LastValidatedClientAuthentication { get; private set; }

    public string? LastLoginIdTokenSubject { get; private set; }

    public string? LastLoginUserInfoSubject { get; private set; }

    public string? LastRefreshIdTokenSubject { get; private set; }

    public string? LastRefreshUserInfoSubject { get; private set; }

    public IReadOnlyList<string> ClientAuthenticationFailures => clientAuthenticationFailures;

    public IReadOnlyList<string> UnexpectedRequests => unexpectedRequests;

    public void RegisterAuthorization(string nonce, string codeChallenge)
    {
        ExpectedNonce = nonce;
        ExpectedCodeChallenge = codeChallenge;
    }

    protected override async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        if (request.RequestUri is null
            || !string.Equals(
                request.RequestUri.GetLeftPart(UriPartial.Authority),
                Authority,
                StringComparison.Ordinal))
        {
            unexpectedRequests.Add($"{request.Method} {request.RequestUri}");
            return Error(HttpStatusCode.NotFound);
        }

        var path = request.RequestUri.AbsolutePath;
        if (request.Method == HttpMethod.Get && path == "/.well-known/openid-configuration")
            return Discovery();

        if (request.Method == HttpMethod.Get && path == "/jwks")
            return Json(new { keys = new[] { PublicJwk(idTokenSigningKey, IdTokenSigningKeyId) } });

        if (request.Method == HttpMethod.Post && path == "/token")
            return await TokenAsync(request, cancellationToken);

        if (request.Method == HttpMethod.Get && path == "/userinfo")
            return UserInfo(request);

        if (request.Method == HttpMethod.Post && path == "/revoke")
        {
            RevocationRequests++;
            if (RevocationUnavailable)
                throw new HttpRequestException("Test provider unavailable");
            return new HttpResponseMessage(HttpStatusCode.OK);
        }

        unexpectedRequests.Add($"{request.Method} {request.RequestUri}");
        return Error(HttpStatusCode.NotFound);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            idTokenSigningKey.Dispose();
            clientAssertionVerificationKey.Dispose();
        }

        base.Dispose(disposing);
    }

    private static HttpResponseMessage Discovery() =>
        Json(new
        {
            issuer = Authority,
            authorization_endpoint = Authority + "/authorize",
            token_endpoint = Authority + "/token",
            userinfo_endpoint = Authority + "/userinfo",
            jwks_uri = Authority + "/jwks",
            revocation_endpoint = Authority + "/revoke",
        });

    private async Task<HttpResponseMessage> TokenAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        var form = await ReadFormAsync(request, cancellationToken);
        if (!ValidateClientAuthentication(request, form))
            return Error(HttpStatusCode.Unauthorized, "invalid_client");

        return form["grant_type"] switch
        {
            "authorization_code" => AuthorizationCodeToken(form),
            "refresh_token" => RefreshToken(form),
            _ => Error(HttpStatusCode.BadRequest, "unsupported_grant_type"),
        };
    }

    private HttpResponseMessage AuthorizationCodeToken(IReadOnlyDictionary<string, string> form)
    {
        AuthorizationCodeRequests++;
        LastAuthorizationCodeVerifier = form.GetValueOrDefault("code_verifier");

        if (!string.Equals(form.GetValueOrDefault("code"), AuthorizationCode, StringComparison.Ordinal)
            || string.IsNullOrWhiteSpace(ExpectedNonce)
            || string.IsNullOrWhiteSpace(ExpectedCodeChallenge)
            || !ValidatePkce(form.GetValueOrDefault("code_verifier"), ExpectedCodeChallenge))
        {
            return Error(HttpStatusCode.BadRequest, "invalid_grant");
        }

        var idTokenSubject = LoginFailure == LoginIdentityFailure.EmptyIdTokenSubject
            ? string.Empty
            : OriginalSubject;
        var userInfoSubject = LoginFailure switch
        {
            LoginIdentityFailure.EmptyUserInfoSubject => string.Empty,
            LoginIdentityFailure.MismatchedUserInfoSubject => MismatchedSubject,
            _ => OriginalSubject,
        };
        var issuer = LoginFailure == LoginIdentityFailure.WrongIssuer
            ? Authority + "-wrong"
            : Authority;
        var audience = LoginFailure == LoginIdentityFailure.WrongAudience
            ? "wrong-audience"
            : ClientId;
        var algorithm = LoginFailure == LoginIdentityFailure.Rs512
            ? SecurityAlgorithms.RsaSha512
            : SecurityAlgorithms.RsaSha256;
        var nonce = LoginFailure == LoginIdentityFailure.WrongNonce
            ? "wrong-nonce"
            : ExpectedNonce;

        LastLoginIdTokenSubject = idTokenSubject;
        LastLoginUserInfoSubject = userInfoSubject;
        loginAccessToken = $"login-access-{AuthorizationCodeRequests}";

        return Json(new
        {
            access_token = loginAccessToken,
            refresh_token = InitialRefreshToken,
            id_token = CreateIdToken(idTokenSubject, nonce, issuer, audience, algorithm),
            expires_in = InitialExpiresIn,
            token_type = "Bearer",
        });
    }

    private HttpResponseMessage RefreshToken(IReadOnlyDictionary<string, string> form)
    {
        RefreshRequests++;

        if (RejectRefresh)
            return Error(HttpStatusCode.Unauthorized, "invalid_grant");

        if (!string.Equals(form.GetValueOrDefault("refresh_token"), InitialRefreshToken, StringComparison.Ordinal))
            return Error(HttpStatusCode.BadRequest, "invalid_grant");

        var idTokenSubject = RefreshFailure == RefreshIdentityFailure.MismatchedIdTokenSubject
            ? MismatchedSubject
            : OriginalSubject;
        var userInfoSubject = RefreshFailure switch
        {
            RefreshIdentityFailure.EmptyUserInfoSubject => string.Empty,
            RefreshIdentityFailure.MismatchedUserInfoSubject => MismatchedSubject,
            _ => OriginalSubject,
        };

        LastRefreshIdTokenSubject = idTokenSubject;
        LastRefreshUserInfoSubject = userInfoSubject;
        refreshAccessToken = $"refresh-access-{RefreshRequests}";

        return Json(new
        {
            access_token = refreshAccessToken,
            refresh_token = $"rotated-refresh-{RefreshRequests}",
            id_token = CreateIdToken(
                idTokenSubject,
                nonce: null,
                Authority,
                ClientId,
                SecurityAlgorithms.RsaSha256),
            expires_in = 3600,
            token_type = "Bearer",
        });
    }

    private HttpResponseMessage UserInfo(HttpRequestMessage request)
    {
        if (!string.Equals(request.Headers.Authorization?.Scheme, "Bearer", StringComparison.Ordinal))
            return Error(HttpStatusCode.Unauthorized);

        var accessToken = request.Headers.Authorization?.Parameter;
        string? subject;
        if (string.Equals(accessToken, loginAccessToken, StringComparison.Ordinal))
            subject = LastLoginUserInfoSubject;
        else if (string.Equals(accessToken, refreshAccessToken, StringComparison.Ordinal))
            subject = LastRefreshUserInfoSubject;
        else
            return Error(HttpStatusCode.Unauthorized);

        return Json(new
        {
            sub = subject,
            preferred_username = "test-user",
            name = "Test User",
            email = "test@example.test",
        });
    }

    private bool ValidateClientAuthentication(
        HttpRequestMessage request,
        IReadOnlyDictionary<string, string> form)
    {
        if (!string.Equals(
                request.Content?.Headers.ContentType?.MediaType,
                "application/x-www-form-urlencoded",
                StringComparison.Ordinal))
        {
            FailClientAuthentication("Token requests must use application/x-www-form-urlencoded.");
            return false;
        }

        var valid = variant switch
        {
            BffVariant.ClientSecretBasic => ValidateClientSecretBasic(request, form),
            BffVariant.PrivateKeyJwt => ValidatePrivateKeyJwt(request, form),
            _ => throw new ArgumentOutOfRangeException(),
        };

        if (valid)
        {
            LastValidatedClientAuthentication = variant == BffVariant.PrivateKeyJwt
                ? "private_key_jwt"
                : "client_secret_basic";
        }

        return valid;
    }

    private bool ValidateClientSecretBasic(
        HttpRequestMessage request,
        IReadOnlyDictionary<string, string> form)
    {
        var expectedCredential = Convert.ToBase64String(
            Encoding.UTF8.GetBytes($"{ClientId}:{ClientSecret}"));
        if (!string.Equals(request.Headers.Authorization?.Scheme, "Basic", StringComparison.Ordinal)
            || !string.Equals(
                request.Headers.Authorization?.Parameter,
                expectedCredential,
                StringComparison.Ordinal))
        {
            FailClientAuthentication("client_secret_basic credentials were missing or invalid.");
            return false;
        }

        if (form.ContainsKey("client_assertion") || form.ContainsKey("client_assertion_type"))
        {
            FailClientAuthentication("client_secret_basic request also contained client_assertion fields.");
            return false;
        }

        return true;
    }

    private bool ValidatePrivateKeyJwt(
        HttpRequestMessage request,
        IReadOnlyDictionary<string, string> form)
    {
        if (request.Headers.Authorization is not null
            || !string.Equals(form.GetValueOrDefault("client_id"), ClientId, StringComparison.Ordinal)
            || !string.Equals(
                form.GetValueOrDefault("client_assertion_type"),
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                StringComparison.Ordinal))
        {
            FailClientAuthentication("private_key_jwt client fields were missing or invalid.");
            return false;
        }

        var assertion = form.GetValueOrDefault("client_assertion");
        if (string.IsNullOrWhiteSpace(assertion))
        {
            FailClientAuthentication("private_key_jwt client_assertion was empty.");
            return false;
        }

        try
        {
            var handler = new JwtSecurityTokenHandler { MapInboundClaims = false };
            var principal = handler.ValidateToken(assertion, new TokenValidationParameters
            {
                ValidateIssuer = true,
                ValidIssuer = ClientId,
                ValidateAudience = true,
                ValidAudience = request.RequestUri!.AbsoluteUri,
                ValidateIssuerSigningKey = true,
                IssuerSigningKey = new RsaSecurityKey(clientAssertionVerificationKey)
                {
                    KeyId = ClientAssertionSigningKeyId,
                },
                RequireSignedTokens = true,
                RequireExpirationTime = true,
                ValidateLifetime = true,
                ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
                ClockSkew = TimeSpan.FromSeconds(30),
            }, out var validatedToken);

            if (validatedToken is not JwtSecurityToken jwt
                || !string.Equals(jwt.Header.Alg, SecurityAlgorithms.RsaSha256, StringComparison.Ordinal)
                || !string.Equals(
                    principal.FindFirst(JwtRegisteredClaimNames.Sub)?.Value,
                    ClientId,
                    StringComparison.Ordinal)
                || string.IsNullOrWhiteSpace(principal.FindFirst(JwtRegisteredClaimNames.Jti)?.Value))
            {
                FailClientAuthentication("private_key_jwt claims were invalid.");
                return false;
            }

            return true;
        }
        catch (Exception ex) when (ex is SecurityTokenException or ArgumentException)
        {
            FailClientAuthentication($"private_key_jwt validation failed: {ex.Message}");
            return false;
        }
    }

    private void FailClientAuthentication(string message) =>
        clientAuthenticationFailures.Add(message);

    private string CreateIdToken(
        string subject,
        string? nonce,
        string issuer,
        string audience,
        string algorithm)
    {
        var now = DateTime.UtcNow;
        var claims = new List<Claim> { new(JwtRegisteredClaimNames.Sub, subject) };
        if (nonce is not null)
            claims.Add(new Claim(JwtRegisteredClaimNames.Nonce, nonce));

        var credentials = new SigningCredentials(
            new RsaSecurityKey(idTokenSigningKey) { KeyId = IdTokenSigningKeyId },
            algorithm);
        var token = new JwtSecurityToken(
            issuer,
            audience,
            claims,
            now.AddMinutes(-1),
            now.AddMinutes(5),
            credentials);

        return new JwtSecurityTokenHandler().WriteToken(token);
    }

    private static bool ValidatePkce(string? codeVerifier, string expectedChallenge)
    {
        if (string.IsNullOrWhiteSpace(codeVerifier))
            return false;

        var challenge = Base64UrlEncoder.Encode(
            SHA256.HashData(Encoding.ASCII.GetBytes(codeVerifier)));
        return string.Equals(challenge, expectedChallenge, StringComparison.Ordinal);
    }

    private static async Task<IReadOnlyDictionary<string, string>> ReadFormAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        var body = request.Content is null
            ? string.Empty
            : await request.Content.ReadAsStringAsync(cancellationToken);
        return QueryHelpers.ParseQuery(body)
            .ToDictionary(
                item => item.Key,
                item => item.Value.ToString(),
                StringComparer.Ordinal);
    }

    private static object PublicJwk(RSA key, string keyId)
    {
        var parameters = key.ExportParameters(includePrivateParameters: false);
        return new
        {
            kty = "RSA",
            use = "sig",
            kid = keyId,
            alg = SecurityAlgorithms.RsaSha256,
            n = Base64UrlEncoder.Encode(parameters.Modulus!),
            e = Base64UrlEncoder.Encode(parameters.Exponent!),
        };
    }

    private static HttpResponseMessage Json(object value, HttpStatusCode statusCode = HttpStatusCode.OK) =>
        new(statusCode)
        {
            Content = new StringContent(
                JsonSerializer.Serialize(value),
                Encoding.UTF8,
                "application/json"),
        };

    private static HttpResponseMessage Error(HttpStatusCode statusCode, string? error = null) =>
        Json(new { error = error ?? "invalid_request" }, statusCode);
}
