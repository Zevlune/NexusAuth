using System.Security.Cryptography;
using System.Text;
using Luck.DDD.Domain.Domain.Entities;

namespace NexusAuth.Domain.Entities;

/// <summary>
/// One-time server-side state for a prompt=login or max_age reauthentication transaction.
/// The raw identifier is carried in the authorization return URL; only its hash is persisted.
/// </summary>
public sealed class AuthorizationReauthenticationRequest : EntityWithIdentity<Guid>
{
    public const int RequestIdByteLength = 32;
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(10);

    public string RequestIdHash { get; private set; } = default!;

    public string BrowserBindingHash { get; private set; } = default!;

    public string AuthorizationRequestHash { get; private set; } = default!;

    /// <summary>
    /// Retained for migration compatibility. Authorization decisions use
    /// <see cref="CreatedAt"/> and the server-side SSO session timestamp.
    /// </summary>
    public DateTimeOffset AuthenticatedAfter { get; private set; }

    public Guid? UserId { get; private set; }

    public Guid? SessionId { get; private set; }

    public DateTimeOffset CreatedAt { get; private set; }

    public DateTimeOffset ExpiresAt { get; private set; }

    public DateTimeOffset? BoundAt { get; private set; }

    public DateTimeOffset? ConsumedAt { get; private set; }

    private AuthorizationReauthenticationRequest(Guid id) : base(id)
    {
    }

    public static AuthorizationReauthenticationRequestCreationResult Create(
        string authorizationRequest,
        DateTimeOffset? createdAt = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(authorizationRequest);

        var now = (createdAt ?? DateTimeOffset.UtcNow).ToUniversalTime();
        var rawRequestId = GenerateRequestId();
        var browserBindingToken = GenerateRequestId();
        var request = new AuthorizationReauthenticationRequest(Guid.NewGuid())
        {
            RequestIdHash = HashIdentifier(rawRequestId),
            BrowserBindingHash = HashIdentifier(browserBindingToken),
            AuthorizationRequestHash = HashAuthorizationRequest(authorizationRequest),
            AuthenticatedAfter = now,
            CreatedAt = now,
            ExpiresAt = now.Add(Lifetime),
        };

        return new AuthorizationReauthenticationRequestCreationResult(
            request,
            rawRequestId,
            browserBindingToken);
    }

    public static string GenerateRequestId()
    {
        var bytes = RandomNumberGenerator.GetBytes(RequestIdByteLength);
        return Convert.ToBase64String(bytes)
            .Replace('+', '-')
            .Replace('/', '_')
            .TrimEnd('=');
    }

    public static string HashIdentifier(string requestId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(requestId);
        return Hash(requestId);
    }

    public static string HashAuthorizationRequest(string authorizationRequest)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(authorizationRequest);
        return Hash(authorizationRequest);
    }

    private static string Hash(string value) =>
        Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(value)))
            .Replace('+', '-')
            .Replace('/', '_')
            .TrimEnd('=');
}

public sealed record AuthorizationReauthenticationRequestCreationResult(
    AuthorizationReauthenticationRequest Entity,
    string RawRequestId,
    string RawBrowserBindingToken);
