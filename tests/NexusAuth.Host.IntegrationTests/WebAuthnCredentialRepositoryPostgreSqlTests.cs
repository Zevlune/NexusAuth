using Luck.Framework.UnitOfWorks;
using Microsoft.EntityFrameworkCore;
using NexusAuth.Domain.AggregateRoots.Users;
using NexusAuth.Domain.Entities;
using NexusAuth.Persistence.Repositories;
using Npgsql;
using Xunit;
using AuthDbContext = NexusAuth.Persistence.DbContext;

namespace NexusAuth.Host.IntegrationTests;

public sealed class WebAuthnCredentialRepositoryPostgreSqlTests
{
    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(0)]
    public async Task Conditional_insert_rejects_a_security_epoch_advanced_by_ten_ticks(int _)
    {
        var userId = await SeedUserAsync();
        try
        {
            await using var context = CreateContext();
            var user = await context.Users.SingleAsync(item => item.Id == userId);
            user.InvalidateTokens(DateTimeOffset.UtcNow);
            await context.SaveChangesAsync();
            var staleEpoch = user.TokenInvalidBefore;

            user.InvalidateTokens(staleEpoch!.Value);
            await context.SaveChangesAsync();
            var currentEpoch = user.TokenInvalidBefore;
            Assert.Equal(staleEpoch.Value.UtcTicks + 10, currentEpoch!.Value.UtcTicks);

            var repository = new WebAuthnCredentialRepository(new TestUnitOfWork(context));
            var staleCredential = CreateCredential(userId, staleEpoch);
            Assert.False(await repository.TryAddIfUserSecurityEpochAsync(
                staleCredential,
                staleEpoch,
                DateTimeOffset.UtcNow.AddMinutes(5), []));
            Assert.False(await context.WebAuthnCredentials.AsNoTracking()
                .AnyAsync(item => item.Id == staleCredential.Id));

            var currentCredential = CreateCredential(userId, currentEpoch);
            Assert.True(await repository.TryAddIfUserSecurityEpochAsync(
                currentCredential,
                currentEpoch,
                DateTimeOffset.UtcNow.AddMinutes(5), []));
            Assert.True(await context.WebAuthnCredentials.AsNoTracking()
                .AnyAsync(item => item.Id == currentCredential.Id));
            Assert.False(await repository.TryAddIfUserSecurityEpochAsync(
                currentCredential,
                currentEpoch,
                DateTimeOffset.UtcNow.AddMinutes(5), []));
        }
        finally
        {
            await DeleteUserAsync(userId);
        }
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(0)]
    public async Task Conditional_insert_rechecks_the_deadline_after_waiting_for_the_user_lock(int _)
    {
        var userId = await SeedUserAsync();
        try
        {
            DateTimeOffset? epoch;
            await using (var epochContext = CreateContext())
            {
                var user = await epochContext.Users.SingleAsync(item => item.Id == userId);
                epoch = user.TokenInvalidBefore;
            }

            await using var lockContext = CreateContext();
            await using var transaction = await lockContext.Database.BeginTransactionAsync();
            await lockContext.Database.ExecuteSqlInterpolatedAsync($"""
                SELECT 1
                FROM nexusauth.users
                WHERE id = {userId}
                FOR UPDATE;
                """);

            var deadline = DateTimeOffset.UtcNow.AddSeconds(1);
            var credential = CreateCredential(userId, DateTimeOffset.UtcNow);
            await using var registrationContext = CreateContext();
            var registration = new WebAuthnCredentialRepository(new TestUnitOfWork(registrationContext))
                .TryAddIfUserSecurityEpochAsync(credential, epoch, deadline, []);

            await Task.Delay(150);
            Assert.False(registration.IsCompleted);

            var remaining = deadline - DateTimeOffset.UtcNow;
            if (remaining > TimeSpan.Zero)
                await Task.Delay(remaining + TimeSpan.FromMilliseconds(150));

            await transaction.CommitAsync();
            Assert.False(await registration.WaitAsync(TimeSpan.FromSeconds(5)));

            await using var verifyContext = CreateContext();
            Assert.False(await verifyContext.WebAuthnCredentials.AsNoTracking()
                .AnyAsync(item => item.Id == credential.Id));
        }
        finally
        {
            await DeleteUserAsync(userId);
        }
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Registration_waits_for_totp_change_and_rejects_stale_factor_set(bool disable)
    {
        var userId = await SeedUserAsync();
        try
        {
            await using var factorContext = CreateContext();
            var user = await factorContext.Users.SingleAsync(item => item.Id == userId);
            var now = DateTimeOffset.UtcNow;
            var totp = UserCredential.CreatePendingTotp(userId, "protected-secret", now.AddMinutes(5), now: now);
            factorContext.Add(totp);
            await factorContext.SaveChangesAsync();
            var factorRepository = new UserCredentialRepository(new TestUnitOfWork(factorContext));
            if (disable)
                Assert.True(await factorRepository.TryConfirmTotpAsync(totp.Id, userId, "protected-secret", 1, now, user.Version));

            await using var transaction = await factorContext.Database.BeginTransactionAsync();
            if (disable)
                Assert.True(await factorRepository.DisableAsync(totp.Id, userId, now));
            else
                Assert.True(await factorRepository.TryConfirmTotpAsync(totp.Id, userId, "protected-secret", 1, now, user.Version));

            var credential = CreateCredential(userId, now);
            await using var registrationContext = CreateContext();
            var registration = new WebAuthnCredentialRepository(new TestUnitOfWork(registrationContext))
                .TryAddIfUserSecurityEpochAsync(credential, user.TokenInvalidBefore, now.AddMinutes(5), disable ? [totp.Id] : []);
            await Task.Delay(150);
            Assert.False(registration.IsCompleted);

            await transaction.CommitAsync();
            Assert.False(await registration.WaitAsync(TimeSpan.FromSeconds(5)));
            await using var verifyContext = CreateContext();
            Assert.False(await verifyContext.WebAuthnCredentials.AsNoTracking().AnyAsync(item => item.Id == credential.Id));
        }
        finally
        {
            await DeleteUserAsync(userId);
        }
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(0)]
    public async Task Registration_uses_ambient_transaction_and_rollback_leaves_no_credential(int _)
    {
        var userId = await SeedUserAsync();
        try
        {
            var credential = CreateCredential(userId, DateTimeOffset.UtcNow);
            await using (var context = CreateContext())
            await using (var transaction = await context.Database.BeginTransactionAsync())
            {
                var user = await context.Users.SingleAsync(item => item.Id == userId);
                Assert.True(await new WebAuthnCredentialRepository(new TestUnitOfWork(context))
                    .TryAddIfUserSecurityEpochAsync(credential, user.TokenInvalidBefore, DateTimeOffset.UtcNow.AddMinutes(5), []));
                await Assert.ThrowsAsync<PostgresException>(async () =>
                    await context.Database.ExecuteSqlRawAsync("SELECT 1 / 0"));
                await transaction.RollbackAsync();
            }

            await using var verifyContext = CreateContext();
            Assert.False(await verifyContext.WebAuthnCredentials.AsNoTracking().AnyAsync(item => item.Id == credential.Id));
        }
        finally
        {
            await DeleteUserAsync(userId);
        }
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(0)]
    public async Task Registration_rejects_repeatable_read_transactions(int _)
    {
        var userId = await SeedUserAsync();
        try
        {
            await using var context = CreateContext();
            await using var transaction = await context.Database.BeginTransactionAsync(System.Data.IsolationLevel.RepeatableRead);
            var user = await context.Users.SingleAsync(item => item.Id == userId);
            var credential = CreateCredential(userId, DateTimeOffset.UtcNow);
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                new WebAuthnCredentialRepository(new TestUnitOfWork(context))
                    .TryAddIfUserSecurityEpochAsync(credential, user.TokenInvalidBefore, DateTimeOffset.UtcNow.AddMinutes(5), []));
            Assert.False(await context.WebAuthnCredentials.AsNoTracking().AnyAsync(item => item.Id == credential.Id));
            await transaction.RollbackAsync();
        }
        finally
        {
            await DeleteUserAsync(userId);
        }
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(0)]
    public async Task Matching_totp_authorization_can_register_a_second_passkey(int _)
    {
        var userId = await SeedUserAsync();
        try
        {
            await using var context = CreateContext();
            var user = await context.Users.SingleAsync(item => item.Id == userId);
            var now = DateTimeOffset.UtcNow;
            var totp = UserCredential.CreatePendingTotp(userId, "protected-secret", now.AddMinutes(5), now: now);
            context.Add(totp);
            await context.SaveChangesAsync();
            Assert.True(await new UserCredentialRepository(new TestUnitOfWork(context))
                .TryConfirmTotpAsync(totp.Id, userId, "protected-secret", 1, now, user.Version));

            var repository = new WebAuthnCredentialRepository(new TestUnitOfWork(context));
            Assert.True(await repository.TryAddIfUserSecurityEpochAsync(
                CreateCredential(userId, now), user.TokenInvalidBefore, now.AddMinutes(5), [totp.Id]));
            Assert.True(await repository.TryAddIfUserSecurityEpochAsync(
                CreateCredential(userId, now), user.TokenInvalidBefore, now.AddMinutes(5), [totp.Id]));
            Assert.Equal(2, await context.WebAuthnCredentials.CountAsync(item => item.UserId == userId));
        }
        finally
        {
            await DeleteUserAsync(userId);
        }
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(0)]
    public async Task Concurrent_registration_challenge_consumption_succeeds_once(int _)
    {
        var userId = await SeedUserAsync();
        var challengeToken = Guid.NewGuid().ToString("N");
        try
        {
            await using (var seedContext = CreateContext())
            {
                var now = DateTimeOffset.UtcNow;
                var challenge = WebAuthnChallenge.Create(
                    challengeToken,
                    WebAuthnChallenge.RegistrationPurpose,
                    userId,
                    "{}",
                    null,
                    false,
                    now.AddMinutes(5),
                    now);
                seedContext.Add(challenge);
                await seedContext.SaveChangesAsync();
            }

            await using var firstContext = CreateContext();
            await using var secondContext = CreateContext();
            var consumptions = await Task.WhenAll(
                new WebAuthnChallengeRepository(new TestUnitOfWork(firstContext))
                    .TryConsumeAsync(challengeToken, WebAuthnChallenge.RegistrationPurpose, DateTimeOffset.UtcNow),
                new WebAuthnChallengeRepository(new TestUnitOfWork(secondContext))
                    .TryConsumeAsync(challengeToken, WebAuthnChallenge.RegistrationPurpose, DateTimeOffset.UtcNow));

            Assert.Single(consumptions, challenge => challenge is not null);
        }
        finally
        {
            await DeleteUserAsync(userId);
        }
    }

    private static WebAuthnCredential CreateCredential(Guid userId, DateTimeOffset? now) =>
        WebAuthnCredential.Create(
            userId,
            Guid.NewGuid().ToByteArray(),
            [1, 2, 3, 4],
            0,
            Guid.NewGuid(),
            ["internal"],
            isBackupEligible: true,
            isBackedUp: true,
            "Regression Passkey",
            now);

    private static async Task<Guid> SeedUserAsync()
    {
        await using var context = CreateContext();
        var user = User.Create(
            $"webauthn-epoch-{Guid.NewGuid():N}",
            "Test-password-only-123!",
            "WebAuthn epoch test");
        context.Add(user);
        await context.SaveChangesAsync();
        return user.Id;
    }

    private static async Task DeleteUserAsync(Guid userId)
    {
        await using var context = CreateContext();
        await context.WebAuthnCredentials.Where(item => item.UserId == userId).ExecuteDeleteAsync();
        await context.WebAuthnChallenges.Where(item => item.UserId == userId).ExecuteDeleteAsync();
        await context.UserCredentials.Where(item => item.UserId == userId).ExecuteDeleteAsync();
        await context.Users.Where(item => item.Id == userId).ExecuteDeleteAsync();
    }

    private static AuthDbContext CreateContext()
    {
        var connectionString = Environment.GetEnvironmentVariable(PostgreSqlTimestampTests.ConnectionVariable)
            ?? throw new InvalidOperationException(
                $"Set {PostgreSqlTimestampTests.ConnectionVariable} to an isolated test database.");
        var settings = new NpgsqlConnectionStringBuilder(connectionString);
        if (settings.Host is not "localhost" and not "127.0.0.1"
            || settings.Database?.EndsWith("_utc_regression", StringComparison.Ordinal) != true)
            throw new InvalidOperationException(
                "WebAuthn repository regressions require a local database ending in _utc_regression.");
        return new AuthDbContext(new DbContextOptionsBuilder<AuthDbContext>().UseNpgsql(connectionString).Options);
    }

    private sealed class TestUnitOfWork(AuthDbContext context) : IUnitOfWork
    {
        public ILuckDbContext GetLuckDbContext() => context;
        public Task<int> CommitAsync(CancellationToken ct = default) => context.SaveChangesAsync(ct);
    }
}
