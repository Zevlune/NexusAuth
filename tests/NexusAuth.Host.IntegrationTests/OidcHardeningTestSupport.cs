using System.Reflection;
using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using NexusAuth.Application.Clients;
using NexusAuth.Application.Services.Security;
using NexusAuth.Application.Services.Tokens;
using NexusAuth.Domain.AggregateRoots.ApiResources;
using NexusAuth.Domain.AggregateRoots.OAuthClients;
using NexusAuth.Domain.AggregateRoots.Users;
using NexusAuth.Domain.Entities;
using NexusAuth.Domain.Repositories;
using NexusAuth.Shared.OAuth;

namespace NexusAuth.Host.IntegrationTests;

/// <summary>
/// Interface proxy used by the OIDC hardening tests. Unhandled Task methods complete successfully and
/// unhandled Task&lt;T&gt; methods return default(T), so a test only implements the members it exercises.
/// </summary>
public class HardeningProxy : DispatchProxy
{
    private Func<MethodInfo, object?[]?, object?> handler = null!;

    public static T Create<T>(Func<MethodInfo, object?[]?, object?> handler) where T : class
    {
        var proxy = DispatchProxy.Create<T, HardeningProxy>();
        ((HardeningProxy)(object)proxy).handler = handler;
        return proxy;
    }

    public static object? InvokeTransactionCallback(object?[]? args)
    {
        ArgumentNullException.ThrowIfNull(args);
        dynamic operation = args[0] ?? throw new ArgumentNullException(nameof(args));
        return operation((CancellationToken)args[1]!);
    }

    protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
    {
        ArgumentNullException.ThrowIfNull(targetMethod);
        var result = handler(targetMethod, args);
        if (result is not null && targetMethod.ReturnType.IsInstanceOfType(result))
            return result;
        if (targetMethod.ReturnType == typeof(Task))
            return Task.CompletedTask;
        if (targetMethod.ReturnType.IsGenericType
            && targetMethod.ReturnType.GetGenericTypeDefinition() == typeof(Task<>))
        {
            var resultType = targetMethod.ReturnType.GetGenericArguments()[0];
            var value = result ?? (resultType.IsValueType ? Activator.CreateInstance(resultType) : null);
            return typeof(Task).GetMethod(nameof(Task.FromResult))!
                .MakeGenericMethod(resultType)
                .Invoke(null, [value]);
        }

        return result;
    }
}

/// <summary>
/// Configurable user security policy. It deliberately does not implement <see cref="ISecurityPolicyService"/>
/// itself: the Luck module scans loaded assemblies for IScopedDependency implementations, so a concrete
/// test class would be auto-registered into every test host. The runtime proxy is not scanned.
/// </summary>
public sealed class TestSecurityPolicy
{
    public TestSecurityPolicy(Func<User, bool>? isAllowed = null)
    {
        Service = HardeningProxy.Create<ISecurityPolicyService>((method, args) =>
        {
            if (method.Name == nameof(ISecurityPolicyService.CheckClient))
                return PolicyCheckResult.Success();

            UserChecks++;
            var user = (User)args![0]!;
            var allowed = !BlockedUsers.Contains(user.Id) && (isAllowed?.Invoke(user) ?? true);
            return allowed ? PolicyCheckResult.Success() : PolicyCheckResult.Failure("User is blocked by security policy.");
        });
    }

    public HashSet<Guid> BlockedUsers { get; } = [];

    public int UserChecks { get; private set; }

    public ISecurityPolicyService Service { get; }

    public static TestSecurityPolicy Whitelist(params string[] allowedUsernames) =>
        new(user => allowedUsernames.Contains(user.Username, StringComparer.OrdinalIgnoreCase));
}

public sealed class HardeningSigningCredentialsProvider(SecurityKey signingKey) : ITokenSigningCredentialsProvider
{
    public string Algorithm => SecurityAlgorithms.RsaSha256;

    public string KeyId => signingKey.KeyId!;

    public SigningCredentials GetSigningCredentials() => new(signingKey, SecurityAlgorithms.RsaSha256);

    public TokenValidationParameters CreateTokenValidationParameters(string issuer, string? audience = null, bool validateLifetime = true)
    {
        return new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = issuer,
            ValidateIssuerSigningKey = true,
            IssuerSigningKeys = [signingKey],
            ValidateAudience = !string.IsNullOrWhiteSpace(audience),
            ValidAudience = audience,
            ValidateLifetime = validateLifetime,
            ClockSkew = TimeSpan.Zero,
        };
    }

    public object GetJwk() => new { kid = KeyId };
}

public static class TestAccessTokenGrantStateValidator
{
    public static IAccessTokenGrantStateValidator Active() =>
        HardeningProxy.Create<IAccessTokenGrantStateValidator>((_, _) => true);

    public static IAccessTokenGrantStateValidator Inactive() =>
        HardeningProxy.Create<IAccessTokenGrantStateValidator>((_, _) => false);
}

/// <summary>
/// A real <see cref="TokenService"/> backed by in-memory repositories.
/// </summary>
public sealed class InMemoryTokenServiceHarness : IDisposable
{
    public const string Issuer = "https://issuer.example";

    private readonly RSA rsa = RSA.Create(2048);
    private readonly Dictionary<Guid, User> users = [];
    private readonly Dictionary<string, RefreshToken> refreshTokensByHash = new(StringComparer.Ordinal);
    private readonly Dictionary<string, TokenBlacklistEntry> blacklist = new(StringComparer.Ordinal);
    private readonly List<ApiResource> resources = [];
    private readonly HashSet<string> unavailableClientScopes = new(StringComparer.Ordinal);
    private readonly object stateLock = new();
    private TaskCompletionSource<bool>? heldTokenLookups;
    private TaskCompletionSource<bool>? tokenLookupGate;
    private int tokenLookupsToHold;
    private bool clientIsActive = true;

    public InMemoryTokenServiceHarness(TestSecurityPolicy? policy = null)
    {
        Policy = policy ?? new TestSecurityPolicy();
        var signingKey = new RsaSecurityKey(rsa) { KeyId = "oidc-hardening-test" };
        var userRepository = HardeningProxy.Create<IUserRepository>((method, args) =>
            method.Name == nameof(IUserRepository.FindByIdAsync) ? users.GetValueOrDefault((Guid)args![0]!) : null);
        var blacklistRepository = HardeningProxy.Create<ITokenBlacklistRepository>((method, args) =>
        {
            lock (stateLock)
            {
                switch (method.Name)
                {
                    case nameof(ITokenBlacklistRepository.AddAsync):
                        var entry = (TokenBlacklistEntry)args![0]!;
                        blacklist[entry.Jti] = entry;
                        return null;
                    case nameof(ITokenBlacklistRepository.TryAddAsync):
                        var added = (TokenBlacklistEntry)args![0]!;
                        return blacklist.TryAdd(added.Jti, added);
                    case nameof(ITokenBlacklistRepository.FindByJtiAsync):
                        return blacklist.GetValueOrDefault((string)args![0]!);
                    case nameof(ITokenBlacklistRepository.ExistsActiveAsync):
                        return blacklist.TryGetValue((string)args![0]!, out var existing)
                            && existing.ExpiresAt > (DateTimeOffset)args[1]!;
                    default:
                        return null;
                }
            }
        });
        var refreshTokenRepository = HardeningProxy.Create<IRefreshTokenRepository>((method, args) =>
        {
            Task<RefreshToken?>? heldLookup = null;
            lock (stateLock)
            {
                switch (method.Name)
                {
                    case nameof(IRefreshTokenRepository.AddAsync):
                        var added = (RefreshToken)args![0]!;
                        refreshTokensByHash[added.TokenHash] = Snapshot(added);
                        return null;
                    case nameof(IRefreshTokenRepository.FindByTokenAsync):
                    case nameof(IRefreshTokenRepository.FindByTokenHashAsync):
                        var tokenHash = method.Name == nameof(IRefreshTokenRepository.FindByTokenAsync)
                            ? RefreshToken.Hash((string)args![0]!)
                            : (string)args![0]!;
                        var found = refreshTokensByHash.TryGetValue(tokenHash, out var storedToken)
                            ? Snapshot(storedToken)
                            : null;
                        if (tokenLookupsToHold > 0)
                        {
                            tokenLookupsToHold--;
                            if (tokenLookupsToHold == 0)
                                heldTokenLookups?.TrySetResult(true);
                            heldLookup = AwaitHeldLookupAsync(tokenLookupGate!.Task, found);
                        }
                        return heldLookup ?? Task.FromResult(found);
                    case nameof(IRefreshTokenRepository.RevokeAsync):
                        refreshTokensByHash.Values.FirstOrDefault(token => token.Id == (Guid)args![0]!)?.Revoke();
                        return null;
                    case nameof(IRefreshTokenRepository.RevokeAllForUserAsync):
                        foreach (var token in refreshTokensByHash.Values.Where(token => token.UserId == (Guid)args![0]!))
                            token.Revoke();
                        return null;
                    case nameof(IRefreshTokenRepository.RevokeAllForUserAndClientAsync):
                        var family = refreshTokensByHash.Values
                            .Where(token => token.UserId == (Guid)args![0]! && token.ClientId == (string)args[1]! && !token.IsRevoked)
                            .ToList();
                        family.ForEach(token => token.Revoke());
                        FamilyRevocations++;
                        return family.Count;
                    case nameof(IRefreshTokenRepository.RotateAsync):
                        if (!refreshTokensByHash.TryGetValue((string)args![0]!, out var rotating) || rotating.IsRevoked)
                            return null;

                        var replacement = Snapshot((RefreshToken)args[2]!);
                        var marker = TokenBlacklistEntry.Create(
                            RefreshToken.BuildRotationMarkerJti(rotating.TokenHash),
                            RefreshToken.RotationMarkerTokenType,
                            replacement.UserId.ToString(),
                            replacement.ExpiresAt);
                        if (blacklist.ContainsKey(marker.Jti))
                            throw new InvalidOperationException("The refresh token rotation marker already exists.");

                        rotating.Revoke();
                        refreshTokensByHash[replacement.TokenHash] = replacement;
                        blacklist[marker.Jti] = marker;
                        return Snapshot(replacement);
                    default:
                        return null;
                }
            }
        });
        var apiResources = HardeningProxy.Create<IApiResourceRepository>((method, args) =>
        {
            if (method.Name != nameof(IApiResourceRepository.FindByAudiencesAsync))
                return null;
            var audiences = ((IEnumerable<string>)args![0]!).ToHashSet(StringComparer.Ordinal);
            return (IReadOnlyList<ApiResource>)[.. resources.Where(resource => audiences.Contains(resource.Audience))];
        });
        var clientService = HardeningProxy.Create<IClientService>((method, args) =>
        {
            if (method.Name != nameof(IClientService.ValidateScopesAsync))
                return null;

            ScopeValidationCalls++;
            if (!clientIsActive)
                return ScopeValidationResult.Failure("invalid_client", "Client not found or inactive.");

            var requestedScopes = ((string)args![1]!)
                .Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Distinct(StringComparer.Ordinal)
                .ToArray();
            var unavailableScope = requestedScopes.FirstOrDefault(unavailableClientScopes.Contains);
            if (unavailableScope is not null)
                return ScopeValidationResult.Failure("invalid_scope", $"Scope '{unavailableScope}' is no longer allowed.");

            var resourceScopes = requestedScopes.Where(scope => !OidcScopes.IsStandard(scope)).ToArray();
            foreach (var resourceScope in resourceScopes)
            {
                if (!resources.Any(resource => resource.IsActive
                    && string.Equals(resource.Audience, resourceScope, StringComparison.Ordinal)))
                {
                    return ScopeValidationResult.Failure(
                        "invalid_scope",
                        $"Scope '{resourceScope}' does not correspond to an active resource.");
                }
            }

            if (resourceScopes.Length > 1)
            {
                return ScopeValidationResult.Failure(
                    "invalid_scope",
                    "Requested scopes span multiple audiences. Please request one resource audience per token.");
            }

            return ScopeValidationResult.Success(string.Join(' ', requestedScopes));
        });

        Service = new TokenService(
            refreshTokenRepository,
            blacklistRepository,
            userRepository,
            apiResources,
            clientService,
            Options.Create(new JwtOptions
            {
                Issuer = Issuer,
                DefaultAudience = "default.api",
                AccessTokenLifetimeMinutes = 60,
                RefreshTokenLifetimeMinutes = 60,
            }),
            new HardeningSigningCredentialsProvider(signingKey),
            NullLogger<TokenService>.Instance,
            Policy.Service);
    }

    public TokenService Service { get; }

    public TestSecurityPolicy Policy { get; }

    public int FamilyRevocations { get; private set; }

    public int ScopeValidationCalls { get; private set; }

    public void Add(User user) => users[user.Id] = user;

    public void HoldNextRefreshTokenLookups(int count)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(count, 1);
        lock (stateLock)
        {
            if (tokenLookupGate is not null)
                throw new InvalidOperationException("Refresh token lookups are already being held.");

            tokenLookupGate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            heldTokenLookups = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            tokenLookupsToHold = count;
        }
    }

    public Task WaitForHeldRefreshTokenLookupsAsync() => heldTokenLookups?.Task
        ?? throw new InvalidOperationException("Refresh token lookups are not being held.");

    public void ReleaseHeldRefreshTokenLookups() => tokenLookupGate?.TrySetResult(true);

    public User? FindUser(Guid id) => users.GetValueOrDefault(id);

    public void AddResource(ApiResource resource) => resources.Add(resource);

    public void RevokeClientScope(string scope) => unavailableClientScopes.Add(scope);

    public bool IsRefreshTokenRevoked(string rawToken)
    {
        lock (stateLock)
        {
            return refreshTokensByHash.TryGetValue(RefreshToken.Hash(rawToken), out var token) && token.IsRevoked;
        }
    }

    public RefreshToken GetRefreshToken(string rawToken)
    {
        lock (stateLock)
        {
            return Snapshot(refreshTokensByHash[RefreshToken.Hash(rawToken)]);
        }
    }

    public void Dispose() => rsa.Dispose();

    private static async Task<RefreshToken?> AwaitHeldLookupAsync(
        Task<bool> gate,
        RefreshToken? token)
    {
        await gate;
        return token;
    }

    private static RefreshToken Snapshot(RefreshToken source)
    {
        var constructor = typeof(RefreshToken).GetConstructor(
            System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic,
            binder: null,
            [typeof(Guid)],
            modifiers: null) ?? throw new InvalidOperationException("RefreshToken constructor was not found.");
        var snapshot = (RefreshToken)constructor.Invoke([source.Id]);

        Set(nameof(RefreshToken.TokenHash), source.TokenHash);
        Set(nameof(RefreshToken.ClientId), source.ClientId);
        Set(nameof(RefreshToken.UserId), source.UserId);
        Set(nameof(RefreshToken.Scope), source.Scope);
        Set(nameof(RefreshToken.ClaimsJson), source.ClaimsJson);
        Set(nameof(RefreshToken.IsRevoked), source.IsRevoked);
        Set(nameof(RefreshToken.ExpiresAt), source.ExpiresAt);
        Set(nameof(RefreshToken.CreatedAt), source.CreatedAt);
        return snapshot;

        void Set<T>(string propertyName, T value)
        {
            typeof(RefreshToken).GetProperty(propertyName)!.SetValue(snapshot, value);
        }
    }
}

/// <summary>
/// Minimal <see cref="IAuthenticationService"/> that records sign-outs for controller tests.
/// </summary>
public sealed class RecordingSignOutAuthenticationService : IAuthenticationService
{
    public int SignOutCount { get; private set; }

    public Task SignOutAsync(HttpContext context, string? scheme, AuthenticationProperties? properties)
    {
        SignOutCount++;
        return Task.CompletedTask;
    }

    public Task<AuthenticateResult> AuthenticateAsync(HttpContext context, string? scheme) => Task.FromResult(AuthenticateResult.NoResult());
    public Task ChallengeAsync(HttpContext context, string? scheme, AuthenticationProperties? properties) => Task.CompletedTask;
    public Task ForbidAsync(HttpContext context, string? scheme, AuthenticationProperties? properties) => Task.CompletedTask;
    public Task SignInAsync(HttpContext context, string? scheme, ClaimsPrincipal principal, AuthenticationProperties? properties) => Task.CompletedTask;
}

/// <summary>
/// Client service proxy that answers the authorize-time validation calls with success and records
/// the authentication inputs it receives.
/// </summary>
public static class HardeningClientServices
{
    public static IClientService AcceptingAuthorizeRequests(
        List<ClientAuthenticationInput>? authenticationInputs = null,
        OAuthClient? client = null)
    {
        return HardeningProxy.Create<IClientService>((method, args) => method.Name switch
        {
            nameof(IClientService.ValidateClientRedirectUriAsync) => ClientValidationResult.Success(),
            nameof(IClientService.ValidateClientForAuthorizationAsync) => ClientValidationResult.Success(),
            nameof(IClientService.ValidateScopesAsync) => ScopeValidationResult.Success((string)args![1]!),
            nameof(IClientService.AuthenticateClientAsync) when args![0] is ClientAuthenticationInput input
                => Record(authenticationInputs, input, client),
            _ => null,
        });
    }

    private static ClientAuthenticationResult Record(
        List<ClientAuthenticationInput>? inputs,
        ClientAuthenticationInput input,
        OAuthClient? client)
    {
        inputs?.Add(input);
        return client is null
            ? ClientAuthenticationResult.Failure("invalid_client", "Client not found or inactive.")
            : ClientAuthenticationResult.Success(client);
    }
}
