using System.Data;
using Luck.EntityFrameworkCore.DbContexts;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;

namespace NexusAuth.Persistence.Repositories;

internal static class UserSecurityTransaction
{
    public static async Task<T> ExecuteAsync<T>(
        LuckDbContextBase context,
        Guid userId,
        Func<CancellationToken, Task<T>> operation,
        CancellationToken ct)
    {
        await using var ownedTransaction = context.Database.CurrentTransaction is null
            ? await context.Database.BeginTransactionAsync(IsolationLevel.ReadCommitted, ct)
            : null;
        var transaction = context.Database.CurrentTransaction ?? ownedTransaction
            ?? throw new InvalidOperationException("A user security transaction is required.");

        if (transaction.GetDbTransaction().IsolationLevel != IsolationLevel.ReadCommitted)
            throw new InvalidOperationException("User security operations require read-committed isolation.");

        await context.Database.ExecuteSqlInterpolatedAsync(
            $"SELECT id FROM nexusauth.users WHERE id = {userId} FOR UPDATE", ct);
        var result = await operation(ct);
        if (ownedTransaction is not null)
            await ownedTransaction.CommitAsync(ct);
        return result;
    }
}
