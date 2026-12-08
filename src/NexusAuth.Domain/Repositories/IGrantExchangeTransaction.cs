using NexusAuth.Domain.AggregateRoots.Users;

namespace NexusAuth.Domain.Repositories;

/// <summary>Coordinates single-use grant consumption and persisted token issuance.</summary>
public interface IGrantExchangeTransaction : IScopedDependency
{
    Task<T> ExecuteAsync<T>(Func<CancellationToken, Task<(T Result, bool Commit)>> action, CancellationToken ct);

    /// <summary>Locks and reloads the user's security state until the exchange transaction ends.</summary>
    Task<User?> LockUserAsync(Guid userId, CancellationToken ct);
}
