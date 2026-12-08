using Luck.Framework.Infrastructure.DependencyInjectionModule;

using NexusAuth.Domain.Entities;

namespace NexusAuth.Domain.Repositories;

public interface IAuthorizationReauthenticationStore : IScopedDependency
{
    Task<AuthorizationReauthenticationRequestCreationResult> CreateRequestAsync(
        string authorizationRequest,
        CancellationToken ct);

    Task<bool> TryBindSessionAsync(
        string requestId,
        string authorizationRequest,
        Guid userId,
        Guid sessionId,
        string browserBindingToken,
        CancellationToken ct);

    Task<bool> ConsumeAsync(
        string requestId,
        string authorizationRequest,
        Guid userId,
        Guid sessionId,
        string browserBindingToken,
        CancellationToken ct);
}
