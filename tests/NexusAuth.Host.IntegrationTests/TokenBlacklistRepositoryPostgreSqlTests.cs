using Luck.Framework.UnitOfWorks;
using Microsoft.EntityFrameworkCore;
using NexusAuth.Domain.Entities;
using NexusAuth.Persistence.Repositories;
using Xunit;
using AuthDbContext = NexusAuth.Persistence.DbContext;

namespace NexusAuth.Host.IntegrationTests;

public sealed class TokenBlacklistRepositoryPostgreSqlTests
{
    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task Concurrent_assertion_replay_records_have_one_winner(bool _)
    {
        var jti = $"client_assertion:test:{Guid.NewGuid():N}";
        await using var firstContext = CreateContext();
        await using var secondContext = CreateContext();
        var first = new TokenBlacklistRepository(new TestUnitOfWork(firstContext));
        var second = new TokenBlacklistRepository(new TestUnitOfWork(secondContext));
        var expires = DateTimeOffset.UtcNow.AddMinutes(5);
        try
        {
            var outcomes = await Task.WhenAll(
                first.TryAddAsync(TokenBlacklistEntry.Create(jti, "client_assertion", "test", expires)),
                second.TryAddAsync(TokenBlacklistEntry.Create(jti, "client_assertion", "test", expires)));
            Assert.Single(outcomes, outcome => outcome);
            Assert.Single(outcomes, outcome => !outcome);
        }
        finally
        {
            await using var cleanup = CreateContext();
            await cleanup.TokenBlacklistEntries.Where(entry => entry.Jti == jti).ExecuteDeleteAsync();
        }
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task Try_add_treats_a_duplicate_jti_as_an_idempotent_conflict(bool _)
    {
        await using var context = CreateContext();
        await using var transaction = await context.Database.BeginTransactionAsync();
        var repository = new TokenBlacklistRepository(new TestUnitOfWork(context));
        var jti = $"revocation-{Guid.NewGuid():N}";
        var first = TokenBlacklistEntry.Create(
            jti,
            "access_token",
            "subject",
            DateTimeOffset.UtcNow.AddMinutes(5));
        var duplicate = TokenBlacklistEntry.Create(
            jti,
            "access_token",
            "subject",
            DateTimeOffset.UtcNow.AddMinutes(5));

        Assert.True(await repository.TryAddAsync(first));
        Assert.False(await repository.TryAddAsync(duplicate));
        Assert.Equal(
            1,
            await context.TokenBlacklistEntries.CountAsync(entry => entry.Jti == jti));

        var subsequent = TokenBlacklistEntry.Create(
            $"revocation-{Guid.NewGuid():N}",
            "access_token",
            "subject",
            DateTimeOffset.UtcNow.AddMinutes(5));
        Assert.True(await repository.TryAddAsync(subsequent));
    }

    private static AuthDbContext CreateContext()
    {
        var connection = Environment.GetEnvironmentVariable(PostgreSqlTimestampTests.ConnectionVariable)
            ?? throw new InvalidOperationException(
                $"Set {PostgreSqlTimestampTests.ConnectionVariable} to an isolated test database.");
        return new AuthDbContext(
            new DbContextOptionsBuilder<AuthDbContext>()
                .UseNpgsql(connection)
                .Options);
    }

    private sealed class TestUnitOfWork(AuthDbContext context) : IUnitOfWork
    {
        public ILuckDbContext GetLuckDbContext() => context;

        public Task<int> CommitAsync(CancellationToken ct = default) =>
            context.SaveChangesAsync(ct);
    }
}
