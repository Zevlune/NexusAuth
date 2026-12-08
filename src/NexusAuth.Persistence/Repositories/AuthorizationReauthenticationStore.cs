using Luck.Framework.UnitOfWorks;
using Microsoft.EntityFrameworkCore;
using NexusAuth.Domain.Entities;
using NexusAuth.Domain.Repositories;

namespace NexusAuth.Persistence.Repositories;

public sealed class AuthorizationReauthenticationStore(IUnitOfWork unitOfWork)
    : IAuthorizationReauthenticationStore
{
    private readonly LuckDbContextBase dbContext = unitOfWork.GetLuckDbContext() as LuckDbContextBase
        ?? throw new InvalidOperationException("Failed to resolve LuckDbContext.");
    private readonly IUnitOfWork unitOfWork = unitOfWork;

    public async Task<AuthorizationReauthenticationRequestCreationResult> CreateRequestAsync(
        string authorizationRequest,
        CancellationToken ct)
    {
        var creation = AuthorizationReauthenticationRequest.Create(authorizationRequest);
        dbContext.Add(creation.Entity);
        await unitOfWork.CommitAsync(ct);
        return creation;
    }

    public async Task<bool> TryBindSessionAsync(
        string requestId,
        string authorizationRequest,
        Guid userId,
        Guid sessionId,
        string browserBindingToken,
        CancellationToken ct)
    {
        ValidateIdentifiers(requestId, userId, sessionId, authorizationRequest, browserBindingToken);

        var requestIdHash = AuthorizationReauthenticationRequest.HashIdentifier(requestId);
        var browserBindingHash = AuthorizationReauthenticationRequest.HashIdentifier(browserBindingToken);
        var authorizationRequestHash =
            AuthorizationReauthenticationRequest.HashAuthorizationRequest(authorizationRequest);
        var now = DateTimeOffset.UtcNow;

        var bound = await dbContext.Set<AuthorizationReauthenticationRequest>()
            .Where(request => request.RequestIdHash == requestIdHash
                && request.BrowserBindingHash == browserBindingHash
                && request.AuthorizationRequestHash == authorizationRequestHash
                && dbContext.Set<SsoSession>().Any(session =>
                    session.Id == sessionId
                    && session.UserId == userId
                    && session.CreatedAt > request.CreatedAt
                    && session.RevokedAt == null
                    && session.ExpiresAt > now)
                && request.UserId == null
                && request.SessionId == null
                && request.BoundAt == null
                && request.ConsumedAt == null
                && request.ExpiresAt > now)
            .ExecuteUpdateAsync(
                setters => setters
                    .SetProperty(request => request.UserId, userId)
                    .SetProperty(request => request.SessionId, sessionId)
                    .SetProperty(request => request.BoundAt, now),
                ct);
        if (bound == 1)
            return true;

        return await dbContext.Set<AuthorizationReauthenticationRequest>()
            .AsNoTracking()
            .AnyAsync(request => request.RequestIdHash == requestIdHash
                && request.BrowserBindingHash == browserBindingHash
                && request.AuthorizationRequestHash == authorizationRequestHash
                && dbContext.Set<SsoSession>().Any(session =>
                    session.Id == sessionId
                    && session.UserId == userId
                    && session.CreatedAt > request.CreatedAt
                    && session.RevokedAt == null
                    && session.ExpiresAt > now)
                && request.UserId == userId
                && request.SessionId == sessionId
                && request.ConsumedAt == null
                && request.ExpiresAt > now, ct);
    }

    public async Task<bool> ConsumeAsync(
        string requestId,
        string authorizationRequest,
        Guid userId,
        Guid sessionId,
        string browserBindingToken,
        CancellationToken ct)
    {
        ValidateIdentifiers(requestId, userId, sessionId, authorizationRequest, browserBindingToken);

        var requestIdHash = AuthorizationReauthenticationRequest.HashIdentifier(requestId);
        var browserBindingHash = AuthorizationReauthenticationRequest.HashIdentifier(browserBindingToken);
        var authorizationRequestHash =
            AuthorizationReauthenticationRequest.HashAuthorizationRequest(authorizationRequest);
        var now = DateTimeOffset.UtcNow;

        // This conditional UPDATE is the replay boundary across process instances.
        // Exactly one concurrent callback can observe an unbound row as consumable.
        var consumed = await dbContext.Set<AuthorizationReauthenticationRequest>()
            .Where(request => request.RequestIdHash == requestIdHash
                && request.BrowserBindingHash == browserBindingHash
                && request.AuthorizationRequestHash == authorizationRequestHash
                && request.UserId == userId
                && request.SessionId == sessionId
                && dbContext.Set<SsoSession>().Any(session =>
                    session.Id == sessionId
                    && session.UserId == userId
                    && session.CreatedAt > request.CreatedAt
                    && session.RevokedAt == null
                    && session.ExpiresAt > now)
                && request.BoundAt != null
                && request.ConsumedAt == null
                && request.ExpiresAt > now)
            .ExecuteUpdateAsync(
                setters => setters.SetProperty(request => request.ConsumedAt, now),
                ct);
        return consumed == 1;
    }

    private static void ValidateIdentifiers(
        string requestId,
        Guid userId,
        Guid sessionId,
        string authorizationRequest,
        string browserBindingToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(requestId);
        ArgumentException.ThrowIfNullOrWhiteSpace(authorizationRequest);
        ArgumentException.ThrowIfNullOrWhiteSpace(browserBindingToken);
        if (userId == Guid.Empty)
            throw new ArgumentException("A user id is required.", nameof(userId));
        if (sessionId == Guid.Empty)
            throw new ArgumentException("A session id is required.", nameof(sessionId));
    }
}
