using Luck.EntityFrameworkCore.DbContexts;
using Luck.Framework.UnitOfWorks;
using Microsoft.EntityFrameworkCore;
using NexusAuth.Domain.Entities;
using NexusAuth.Domain.Repositories;

namespace NexusAuth.Persistence.Repositories;

public sealed class AuthenticationDataCleanupRepository(IUnitOfWork unitOfWork)
    : IAuthenticationDataCleanupRepository
{
    private readonly LuckDbContextBase _dbContext = unitOfWork.GetLuckDbContext() as LuckDbContextBase
        ?? throw new InvalidOperationException("Failed to resolve LuckDbContext.");

    public async Task<AuthenticationDataCleanupResult> CleanupAsync(
        DateTimeOffset now,
        DateTimeOffset expiredAtOrBefore,
        DateTimeOffset loginAuditOccurredAtOrBefore,
        int batchSize,
        int maxBatchesPerType,
        CancellationToken ct = default)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(batchSize, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxBatchesPerType, 1);

        var authorizationCodes = await DeleteInBatchesAsync(
            _dbContext.Set<AuthorizationCode>()
                .Where(item => item.ExpiresAt <= expiredAtOrBefore)
                .OrderBy(item => item.ExpiresAt),
            batchSize,
            maxBatchesPerType,
            ct);
        var refreshTokenSet = _dbContext.Set<RefreshToken>();
        var activeRefreshTokens = refreshTokenSet
            .Where(item => !item.IsRevoked && item.ExpiresAt > now);
        var refreshTokens = await DeleteInBatchesAsync(
            refreshTokenSet
                .Where(item => item.ExpiresAt <= expiredAtOrBefore
                    && !(item.IsRevoked
                        && activeRefreshTokens.Any(active => active.UserId == item.UserId
                            && active.ClientId == item.ClientId)))
                .OrderBy(item => item.ExpiresAt),
            batchSize,
            maxBatchesPerType,
            ct);
        var deviceAuthorizations = await DeleteInBatchesAsync(
            _dbContext.Set<DeviceAuthorization>()
                .Where(item => item.ExpiresAt <= expiredAtOrBefore)
                .OrderBy(item => item.ExpiresAt),
            batchSize,
            maxBatchesPerType,
            ct);
        var tokenBlacklistEntries = await DeleteInBatchesAsync(
            _dbContext.Set<TokenBlacklistEntry>()
                .Where(item => item.ExpiresAt <= expiredAtOrBefore
                    && (item.TokenType != RefreshToken.RotationMarkerTokenType
                        || !refreshTokenSet.Any(rotated => item.Jti
                                == RefreshToken.RotationMarkerPrefix + rotated.TokenHash
                            && activeRefreshTokens.Any(active => active.UserId == rotated.UserId
                                && active.ClientId == rotated.ClientId))))
                .OrderBy(item => item.ExpiresAt),
            batchSize,
            maxBatchesPerType,
            ct);
        var webAuthnChallenges = await DeleteInBatchesAsync(
            _dbContext.Set<WebAuthnChallenge>()
                .Where(item => item.ExpiresAt <= expiredAtOrBefore)
                .OrderBy(item => item.ExpiresAt),
            batchSize,
            maxBatchesPerType,
            ct);
        var ssoSessions = await DeleteInBatchesAsync(
            _dbContext.Set<SsoSession>()
                .Where(item => item.ExpiresAt <= expiredAtOrBefore
                    || (item.RevokedAt != null && item.RevokedAt <= expiredAtOrBefore))
                .OrderBy(item => item.ExpiresAt),
            batchSize,
            maxBatchesPerType,
            ct);
        var loginAuditLogs = await DeleteInBatchesAsync(
            _dbContext.Set<LoginAuditLog>()
                .Where(item => item.OccurredAt <= loginAuditOccurredAtOrBefore)
                .OrderBy(item => item.OccurredAt),
            batchSize,
            maxBatchesPerType,
            ct);
        var consentRequests = await DeleteInBatchesAsync(
            _dbContext.Set<ConsentRequest>()
                .Where(item => item.ExpiresAt <= expiredAtOrBefore)
                .OrderBy(item => item.ExpiresAt),
            batchSize,
            maxBatchesPerType,
            ct);
        var authorizationReauthenticationRequests = await DeleteInBatchesAsync(
            _dbContext.Set<AuthorizationReauthenticationRequest>()
                .Where(item => item.ExpiresAt <= expiredAtOrBefore)
                .OrderBy(item => item.ExpiresAt),
            batchSize,
            maxBatchesPerType,
            ct);
        var emailVerificationChallenges = await DeleteExpiredEmailVerificationChallengesAsync(
            now,
            batchSize,
            maxBatchesPerType,
            ct);

        var emailVerificationEvents = 0;
        for (var batch = 0; batch < maxBatchesPerType; batch++)
        {
            var deleted = await _dbContext.Database.ExecuteSqlInterpolatedAsync($"""
                DELETE FROM nexusauth.email_verification_events WHERE ctid IN (
                    SELECT ctid FROM nexusauth.email_verification_events
                    WHERE occurred_at <= {now.AddDays(-1)}
                    ORDER BY occurred_at LIMIT {batchSize} FOR UPDATE SKIP LOCKED
                )
                """, ct);
            emailVerificationEvents += deleted;
            if (deleted < batchSize)
                break;
        }

        return new AuthenticationDataCleanupResult(
            authorizationCodes,
            refreshTokens,
            deviceAuthorizations,
            tokenBlacklistEntries,
            webAuthnChallenges,
            ssoSessions,
            loginAuditLogs,
            consentRequests,
            authorizationReauthenticationRequests,
            emailVerificationChallenges,
            emailVerificationEvents);
    }

    private static async Task<int> DeleteInBatchesAsync<TEntity>(
        IQueryable<TEntity> query,
        int batchSize,
        int maxBatches,
        CancellationToken ct)
        where TEntity : class
    {
        var total = 0;
        for (var batch = 0; batch < maxBatches; batch++)
        {
            var deleted = await query.Take(batchSize).ExecuteDeleteAsync(ct);
            total += deleted;
            if (deleted < batchSize)
                break;
        }

        return total;
    }

    private async Task<int> DeleteExpiredEmailVerificationChallengesAsync(
        DateTimeOffset now,
        int batchSize,
        int maxBatches,
        CancellationToken ct)
    {
        var total = 0;
        for (var batch = 0; batch < maxBatches; batch++)
        {
            var deleted = await _dbContext.Database.ExecuteSqlInterpolatedAsync($"""
                WITH candidates AS (
                    SELECT challenge_key
                    FROM nexusauth.email_verification_challenges
                    WHERE expires_at <= {now}
                    ORDER BY expires_at
                    LIMIT {batchSize}
                    FOR UPDATE SKIP LOCKED
                )
                DELETE FROM nexusauth.email_verification_challenges AS challenge
                USING candidates
                WHERE challenge.challenge_key = candidates.challenge_key
                  AND challenge.expires_at <= {now};
                """, ct);
            total += deleted;
            if (deleted < batchSize)
                break;
        }

        return total;
    }
}
