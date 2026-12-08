using System.Globalization;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using NexusAuth.Domain.AggregateRoots.ApiResources;
using NexusAuth.Domain.Repositories;
using NexusAuth.Shared.OAuth;

namespace NexusAuth.Application.Services.Tokens;

public sealed class AccessTokenGrantStateValidator(
    IOAuthClientRepository clients,
    IApiResourceRepository resources,
    IClientApiResourceRepository clientResources) : IAccessTokenGrantStateValidator
{
    public const string IssuedAtMicrosecondsClaim = "iat_us";

    public async Task<bool> IsActiveAsync(ClaimsPrincipal principal, CancellationToken ct = default)
    {
        var clientId = principal.FindFirst("client_id")?.Value;
        var scope = principal.FindFirst("scope")?.Value;
        if (string.IsNullOrWhiteSpace(clientId) || string.IsNullOrWhiteSpace(scope))
            return false;

        if (!TryGetIssuedAt(principal, out var issuedAt))
            return false;

        var client = await clients.FindByClientIdAsync(clientId, ct);
        if (client is not { IsActive: true }
            || issuedAt <= client.CreatedAt
            || IsAtOrBeforeCutoff(issuedAt, client.AccessTokensInvalidBefore))
        {
            return false;
        }

        var scopes = scope
            .Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Distinct(StringComparer.Ordinal)
            .ToArray();
        if (scopes.Length == 0
            || scopes.Any(requested => !client.AllowedScopes.Contains(requested, StringComparer.Ordinal)))
        {
            return false;
        }

        var resourceScopes = scopes
            .Where(requested => !OidcScopes.IsStandard(requested))
            .ToArray();
        if (resourceScopes.Length == 0)
            return true;
        if (resourceScopes.Length != 1)
            return false;

        var resourceAudience = resourceScopes[0];
        var matchingResources = await resources.FindByAudiencesAsync([resourceAudience], ct);
        var resource = matchingResources.SingleOrDefault();
        if (resource is not { IsActive: true }
            || issuedAt <= resource.CreatedAt
            || IsAtOrBeforeCutoff(issuedAt, resource.AccessTokensInvalidBefore)
            || !HasAudience(principal, resource.Audience))
        {
            return false;
        }

        var assignedResources = await clientResources.GetResourcesByClientIdAsync(client.Id, ct);
        return assignedResources.Any(assigned => assigned.Id == resource.Id);
    }

    private static bool IsAtOrBeforeCutoff(DateTimeOffset issuedAt, DateTimeOffset? cutoff)
    {
        return cutoff.HasValue && issuedAt <= cutoff.Value;
    }

    private static bool HasAudience(ClaimsPrincipal principal, string audience)
    {
        return principal.FindAll(JwtRegisteredClaimNames.Aud)
            .Any(claim => string.Equals(claim.Value, audience, StringComparison.Ordinal));
    }

    private static bool TryGetIssuedAt(ClaimsPrincipal principal, out DateTimeOffset issuedAt)
    {
        var value = principal.FindFirst(JwtRegisteredClaimNames.Iat)?.Value;
        if (!long.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var seconds)
            || seconds is < 0 or > 253402300799)
        {
            issuedAt = default;
            return false;
        }

        var legacyIssuedAt = DateTimeOffset.FromUnixTimeSeconds(seconds);
        var microsecondsValue = principal.FindFirst(IssuedAtMicrosecondsClaim)?.Value;
        if (microsecondsValue is null)
        {
            // Tokens issued before iat_us existed still use conservative
            // whole-second cutoff comparisons.
            issuedAt = legacyIssuedAt;
            return true;
        }

        if (!long.TryParse(microsecondsValue, NumberStyles.None, CultureInfo.InvariantCulture, out var microseconds)
            || microseconds < 0
            || microseconds / 1_000_000 != seconds)
        {
            issuedAt = default;
            return false;
        }

        issuedAt = DateTimeOffset.UnixEpoch.AddTicks(microseconds * 10);
        return true;
    }
}
