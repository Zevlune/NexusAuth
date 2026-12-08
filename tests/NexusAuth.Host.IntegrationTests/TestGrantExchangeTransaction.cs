using NexusAuth.Application.Users;
using NexusAuth.Domain.AggregateRoots.Users;
using NexusAuth.Domain.Repositories;

namespace NexusAuth.Host.IntegrationTests;

internal sealed class TestGrantExchangeTransaction(IUserService users) : IGrantExchangeTransaction
{
    public async Task<T> ExecuteAsync<T>(Func<CancellationToken, Task<(T Result, bool Commit)>> action, CancellationToken ct) =>
        (await action(ct)).Result;

    public Task<User?> LockUserAsync(Guid userId, CancellationToken ct) => users.FindByIdAsync(userId, ct);
}
