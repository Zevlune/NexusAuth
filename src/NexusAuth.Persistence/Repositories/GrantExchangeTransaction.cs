using Microsoft.EntityFrameworkCore.Storage;
using NexusAuth.Domain.AggregateRoots.Users;
using NexusAuth.Domain.Repositories;

namespace NexusAuth.Persistence.Repositories;

public sealed class GrantExchangeTransaction(IUnitOfWork unitOfWork) : IGrantExchangeTransaction
{
    private readonly LuckDbContextBase db = unitOfWork.GetLuckDbContext() as LuckDbContextBase
        ?? throw new InvalidOperationException("Failed to resolve LuckDbContext.");

    public async Task<T> ExecuteAsync<T>(Func<CancellationToken, Task<(T Result, bool Commit)>> action, CancellationToken ct)
    {
        if (db.Database.CurrentTransaction is not null)
            throw new InvalidOperationException("Grant exchange requires its own transaction.");

        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        try
        {
            var (result, commit) = await action(ct);
            if (commit)
                await transaction.CommitAsync(ct);
            else
                await transaction.RollbackAsync(CancellationToken.None);
            return result;
        }
        catch
        {
            await transaction.RollbackAsync(CancellationToken.None);
            throw;
        }
    }

    public async Task<User?> LockUserAsync(Guid userId, CancellationToken ct)
    {
        var transaction = db.Database.CurrentTransaction
            ?? throw new InvalidOperationException("The user lock requires a grant exchange transaction.");
        await using var command = db.Database.GetDbConnection().CreateCommand();
        command.Transaction = transaction.GetDbTransaction();
        command.CommandText = "SELECT 1 FROM nexusauth.users WHERE id = @id FOR UPDATE";
        var parameter = command.CreateParameter();
        parameter.ParameterName = "id";
        parameter.Value = userId;
        command.Parameters.Add(parameter);
        if (await command.ExecuteScalarAsync(ct) is null)
            return null;

        var user = db.Set<User>().Local.FirstOrDefault(item => item.Id == userId);
        if (user is not null)
        {
            await db.Entry(user).ReloadAsync(ct);
            return db.Entry(user).State == EntityState.Detached ? null : user;
        }

        return await db.Set<User>().SingleOrDefaultAsync(item => item.Id == userId, ct);
    }
}
