using System.Security.Cryptography;
using System.Text;
using Luck.Framework.UnitOfWorks;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NexusAuth.Application.Services.Email;
using NexusAuth.Persistence.Repositories;
using NexusAuth.Shared.Email;
using Npgsql;
using Xunit;
using AuthDbContext = NexusAuth.Persistence.DbContext;

namespace NexusAuth.Host.IntegrationTests;

[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class EmailVerificationCodePostgreSqlCollection
{
    public const string Name = "EmailVerificationCodePostgreSql";
}

[Collection(EmailVerificationCodePostgreSqlCollection.Name)]
public sealed class EmailVerificationCodePostgreSqlTests
{
    private const string Purpose = "login";
    private const string Code = "123456";
    private const int MaxAttempts = 5;
    private static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(5);

    [Fact]
    public void Email_verification_code_store_is_auto_registered_as_scoped()
    {
        var services = AutoDependencyServices.Create();

        var descriptor = Assert.Single(services, item => !item.IsKeyedService
            && item.ServiceType == typeof(IEmailVerificationCodeStore)
            && item.ImplementationType == typeof(EmailVerificationCodeStore));
        Assert.Equal(ServiceLifetime.Scoped, descriptor.Lifetime);
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task Email_verification_migration_is_rerunnable(bool _)
    {
        await InstallMigrationTwiceAsync();
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task Reserved_code_is_visible_to_a_second_store_and_consumed_once(bool _)
    {
        await InstallMigrationTwiceAsync();

        var email = UniqueEmail();
        var challengeKey = UniqueChallengeKey();
        var now = new DateTimeOffset(2030, 1, 2, 12, 0, 0, TimeSpan.Zero);

        try
        {
            await using (var reserveContext = CreateContext())
            {
                var reservation = await ReserveAsync(
                    CreateStore(reserveContext),
                    email,
                    challengeKey,
                    Code,
                    DeterministicSalt(challengeKey),
                    now);
                Assert.Equal(EmailVerificationSendStatus.Reserved, reservation.Status);
            }

            await using (var firstConsumeContext = CreateContext())
            {
                Assert.True(await CreateStore(firstConsumeContext).TryMatchAsync(
                    challengeKey,
                    Code,
                    now.AddSeconds(1),
                    MaxAttempts,
                    consume: true,
                    CancellationToken.None));
            }

            await using (var secondConsumeContext = CreateContext())
            {
                Assert.False(await CreateStore(secondConsumeContext).TryMatchAsync(
                    challengeKey,
                    Code,
                    now.AddSeconds(2),
                    MaxAttempts,
                    consume: true,
                    CancellationToken.None));
            }
        }
        finally
        {
            await CleanupAsync(email);
        }
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task Failed_attempts_are_shared_and_invalidate_the_challenge(bool _)
    {
        await InstallMigrationTwiceAsync();
        var email = UniqueEmail();
        var challengeKey = UniqueChallengeKey();
        var now = DateTimeOffset.UtcNow;
        try
        {
            await using var first = CreateContext();
            await using var second = CreateContext();
            Assert.Equal(EmailVerificationSendStatus.Reserved, (await ReserveAsync(
                CreateStore(first), email, challengeKey, Code, DeterministicSalt(challengeKey), now)).Status);
            for (var i = 0; i < MaxAttempts; i++)
            {
                var store = CreateStore(i % 2 == 0 ? first : second);
                Assert.False(await store.TryMatchAsync(challengeKey, "654321", now, MaxAttempts, true));
            }
            Assert.False(await CreateStore(second).TryMatchAsync(challengeKey, Code, now, MaxAttempts, true));
        }
        finally
        {
            await CleanupAsync(email);
        }
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task Concurrent_consumes_have_exactly_one_winner(bool _)
    {
        await InstallMigrationTwiceAsync();

        var email = UniqueEmail();
        var challengeKey = UniqueChallengeKey();
        var now = new DateTimeOffset(2030, 1, 2, 12, 0, 0, TimeSpan.Zero);

        try
        {
            await using (var reserveContext = CreateContext())
            {
                var reservation = await ReserveAsync(
                    CreateStore(reserveContext),
                    email,
                    challengeKey,
                    Code,
                    DeterministicSalt(challengeKey),
                    now);
                Assert.Equal(EmailVerificationSendStatus.Reserved, reservation.Status);
            }

            await using var consumeContext1 = CreateContext();
            await using var consumeContext2 = CreateContext();
            var results = await Task.WhenAll(
                CreateStore(consumeContext1).TryMatchAsync(
                    challengeKey,
                    Code,
                    now.AddSeconds(1),
                    MaxAttempts,
                    consume: true,
                    CancellationToken.None),
                CreateStore(consumeContext2).TryMatchAsync(
                    challengeKey,
                    Code,
                    now.AddSeconds(1),
                    MaxAttempts,
                    consume: true,
                    CancellationToken.None));

            Assert.Equal(1, results.Count(result => result));
            Assert.Equal(1, results.Count(result => !result));
        }
        finally
        {
            await CleanupAsync(email);
        }
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task Concurrent_reservations_for_same_challenge_leave_one_valid_record(bool _)
    {
        await InstallMigrationTwiceAsync();

        var email = UniqueEmail();
        var challengeKey = UniqueChallengeKey();
        var firstSalt = DeterministicSalt($"{challengeKey}:first");
        var secondSalt = DeterministicSalt($"{challengeKey}:second");
        var now = new DateTimeOffset(2030, 1, 2, 12, 0, 0, TimeSpan.Zero);

        try
        {
            await using var reserveContext1 = CreateContext();
            await using var reserveContext2 = CreateContext();
            var results = await Task.WhenAll(
                ReserveAsync(
                    CreateStore(reserveContext1),
                    email,
                    challengeKey,
                    Code,
                    firstSalt,
                    now),
                ReserveAsync(
                    CreateStore(reserveContext2),
                    email,
                    challengeKey,
                    "654321",
                    secondSalt,
                    now));

            Assert.Single(
                results,
                result => result.Status == EmailVerificationSendStatus.Reserved);
            Assert.Single(
                results,
                result => result.Status == EmailVerificationSendStatus.ExistingCode);
            Assert.Equal(1, await CountChallengesAsync(email));

            await using var verifyContext = CreateContext();
            var store = CreateStore(verifyContext);
            var winnerIndex = Array.FindIndex(
                results,
                result => result.Status == EmailVerificationSendStatus.Reserved);
            Assert.InRange(winnerIndex, 0, 1);

            var winnerCode = winnerIndex == 0 ? Code : "654321";
            var losingCode = winnerIndex == 0 ? "654321" : Code;
            Assert.True(await store.TryMatchAsync(
                challengeKey,
                winnerCode,
                now.AddSeconds(1),
                MaxAttempts,
                consume: false,
                CancellationToken.None));
            Assert.False(await store.TryMatchAsync(
                challengeKey,
                losingCode,
                now.AddSeconds(1),
                MaxAttempts,
                consume: false,
                CancellationToken.None));
        }
        finally
        {
            await CleanupAsync(email);
        }
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task Expired_challenge_is_removed_when_matched(bool _)
    {
        await InstallMigrationTwiceAsync();

        var email = UniqueEmail();
        var challengeKey = UniqueChallengeKey();
        var now = new DateTimeOffset(2030, 1, 2, 12, 0, 0, TimeSpan.Zero);

        try
        {
            await using (var reserveContext = CreateContext())
            {
                var reservation = await ReserveAsync(
                    CreateStore(reserveContext),
                    email,
                    challengeKey,
                    Code,
                    DeterministicSalt(challengeKey),
                    now);
                Assert.Equal(EmailVerificationSendStatus.Reserved, reservation.Status);
            }

            await using (var matchContext = CreateContext())
            {
                Assert.False(await CreateStore(matchContext).TryMatchAsync(
                    challengeKey,
                    Code,
                    now.Add(Lifetime),
                    MaxAttempts,
                    consume: true,
                    CancellationToken.None));
            }

            Assert.Equal(0, await CountChallengesAsync(email));
        }
        finally
        {
            await CleanupAsync(email);
        }
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task Remove_challenge_compare_deletes_by_reservation_salt(bool _)
    {
        await InstallMigrationTwiceAsync();

        var email = UniqueEmail();
        var challengeKey = UniqueChallengeKey();
        var now = new DateTimeOffset(2030, 1, 2, 12, 0, 0, TimeSpan.Zero);
        var oldSalt = DeterministicSalt($"{challengeKey}:old");
        var replacementSalt = DeterministicSalt($"{challengeKey}:replacement");

        try
        {
            await using var context = CreateContext();
            var store = CreateStore(context);

            var oldReservation = await ReserveAsync(
                store,
                email,
                challengeKey,
                Code,
                oldSalt,
                now);
            Assert.Equal(EmailVerificationSendStatus.Reserved, oldReservation.Status);

            var replacementReservation = await ReserveAsync(
                store,
                email,
                challengeKey,
                "654321",
                replacementSalt,
                now.Add(Lifetime).AddSeconds(1));
            Assert.Equal(EmailVerificationSendStatus.Reserved, replacementReservation.Status);

            await store.RemoveChallengeAsync(challengeKey, oldSalt, CancellationToken.None);

            Assert.False(await store.TryMatchAsync(
                challengeKey,
                Code,
                now.Add(Lifetime).AddSeconds(2),
                MaxAttempts,
                consume: false,
                CancellationToken.None));
            Assert.True(await store.TryMatchAsync(
                challengeKey,
                "654321",
                now.Add(Lifetime).AddSeconds(2),
                MaxAttempts,
                consume: false,
                CancellationToken.None));
        }
        finally
        {
            await CleanupAsync(email);
        }
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task Periodic_cleanup_counts_expired_events_across_batches_and_sweeps(bool _)
    {
        await InstallMigrationTwiceAsync();
        await using var context = CreateContext();
        await using var transaction = await context.Database.BeginTransactionAsync();
        var now = DateTimeOffset.UnixEpoch;
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(UniqueEmail()));
        await context.Database.ExecuteSqlInterpolatedAsync($"""
            INSERT INTO nexusauth.email_verification_events (email_hash, is_failure, occurred_at)
            SELECT {hash}, false, {now.AddDays(-2)} FROM generate_series(1, 5)
            UNION ALL SELECT {hash}, false, {now}
            """);
        var cleanup = new AuthenticationDataCleanupRepository(new TestUnitOfWork(context));
        foreach (var (deleted, remaining) in new[] { (4, 2), (1, 1), (0, 1) })
        {
            var result = await cleanup.CleanupAsync(now, now.AddDays(-7), now.AddDays(-180),
                batchSize: 2, maxBatchesPerType: 2);

            Assert.Equal(deleted, result.EmailVerificationEvents);
            Assert.Equal(deleted, result.Total);
            var events = await context.Database.SqlQuery<DateTimeOffset>($"""
                SELECT occurred_at AS "Value" FROM nexusauth.email_verification_events WHERE email_hash = {hash}
                """).ToListAsync();
            Assert.Equal(remaining, events.Count);
            Assert.Contains(now, events);
        }
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task Periodic_cleanup_removes_only_expired_challenges(bool _)
    {
        await InstallMigrationTwiceAsync();

        var staleEmail = UniqueEmail();
        var activeEmail = UniqueEmail();
        var now = DateTimeOffset.UtcNow;
        var expiredAtOrBefore = now.AddDays(-7);

        try
        {
            await SeedEmailVerificationCleanupRowsAsync(
                staleEmail,
                activeEmail,
                now);

            await using var context = CreateContext();
            var result = await new AuthenticationDataCleanupRepository(new TestUnitOfWork(context))
                .CleanupAsync(
                    now,
                    expiredAtOrBefore,
                    now.AddDays(-180),
                    batchSize: 100,
                    maxBatchesPerType: 10,
                    CancellationToken.None);

            Assert.True(result.EmailVerificationChallenges >= 1);
            Assert.Equal(0, await CountChallengesAsync(staleEmail));
            Assert.Equal(1, await CountChallengesAsync(activeEmail));
        }
        finally
        {
            await CleanupAsync(staleEmail);
            await CleanupAsync(activeEmail);
        }
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task Periodic_cleanup_skips_an_expired_challenge_locked_by_another_transaction(bool _)
    {
        await InstallMigrationTwiceAsync();

        var email = UniqueEmail();
        var challengeKey = UniqueChallengeKey();
        var now = DateTimeOffset.UtcNow;
        var expiredAtOrBefore = now.AddDays(-7);

        try
        {
            await SeedChallengeAsync(
                email,
                challengeKey,
                now.AddMinutes(-1),
                now.AddMinutes(-1).Subtract(Lifetime));

            await using (var lockConnection = new NpgsqlConnection(ConnectionString()))
            {
                await lockConnection.OpenAsync(CancellationToken.None);
                await using (var lockTransaction =
                    await lockConnection.BeginTransactionAsync(CancellationToken.None))
                {
                    await using (var lockCommand = new NpgsqlCommand(
                        """
                        SELECT challenge_key
                        FROM nexusauth.email_verification_challenges
                        WHERE challenge_key = @challenge_key
                        FOR UPDATE;
                        """,
                        lockConnection,
                        lockTransaction))
                    {
                        lockCommand.Parameters.AddWithValue("challenge_key", challengeKey);
                        Assert.Equal(
                            challengeKey,
                            await lockCommand.ExecuteScalarAsync(CancellationToken.None));
                    }

                    await using (var cleanupContext = CreateContext())
                    {
                        await new AuthenticationDataCleanupRepository(new TestUnitOfWork(cleanupContext))
                            .CleanupAsync(
                                now,
                                expiredAtOrBefore,
                                now.AddDays(-180),
                                batchSize: 10_000,
                                maxBatchesPerType: 10,
                                CancellationToken.None);
                    }

                    Assert.Equal(1, await CountChallengesAsync(email));
                    await lockTransaction.CommitAsync(CancellationToken.None);
                }
            }

            await using (var cleanupContext = CreateContext())
            {
                var result = await new AuthenticationDataCleanupRepository(new TestUnitOfWork(cleanupContext))
                    .CleanupAsync(
                        now,
                        expiredAtOrBefore,
                        now.AddDays(-180),
                        batchSize: 10_000,
                        maxBatchesPerType: 10,
                        CancellationToken.None);
                Assert.True(result.EmailVerificationChallenges >= 1);
            }

            Assert.Equal(0, await CountChallengesAsync(email));
        }
        finally
        {
            await CleanupAsync(email);
        }
    }

    [PostgreSqlTheory]
    [InlineData(true)]
    public async Task Independent_hosts_share_rolling_send_budget_even_after_delivery_failure(bool _)
    {
        await InstallMigrationTwiceAsync();
        var email = UniqueEmail();
        var clock = new TestClock();
        var sender = new TestSender();
        ServiceProvider Host() => new ServiceCollection()
            .AddSingleton<EmailSendRateLimiter>()
            .AddSingleton<IEmailSender>(sender)
            .AddScoped(_ => CreateContext())
            .AddScoped<IEmailVerificationCodeStore, EmailVerificationCodeStore>()
            .BuildServiceProvider();
        EmailVerificationCodeService Service(ServiceProvider host) => new(
            host.GetRequiredService<IServiceScopeFactory>(), Options.Create(new SmtpOptions { Enabled = true }), clock);

        await using var hostA = Host();
        await using var hostB = Host();
        var a = Service(hostA);
        var b = Service(hostB);
        try
        {
            sender.Fail = true;
            await Assert.ThrowsAsync<IOException>(() => a.SendAsync(email, "login", "first"));
            sender.Fail = false;
            var cooldown = await Assert.ThrowsAsync<EmailCodeRequestException>(() =>
                b.SendAsync(email.ToUpperInvariant(), "reset-password", "second"));
            Assert.Equal(60, cooldown.RetryAfterSeconds);
            for (var i = 1; i < 10; i++)
            {
                clock.Minutes = i;
                await (i % 2 == 0 ? a : b).SendAsync(email, "login", $"account-{i}");
            }
            clock.Minutes = 10;
            await Assert.ThrowsAsync<InvalidOperationException>(() => b.SendAsync(email, "login", "extra"));
            Assert.Equal(10, sender.Attempts);
            clock.Minutes = 60;
            await b.SendAsync(email, "login", "next");
            Assert.Equal(11, sender.Attempts);
            for (var i = 11; i < 30; i++)
            {
                clock.Minutes = i / 10 * 60 + i % 10;
                await (i % 2 == 0 ? a : b).SendAsync(email, "login", $"account-{i}");
            }
            clock.Minutes = 180;
            await Assert.ThrowsAsync<InvalidOperationException>(() => a.SendAsync(email, "login", "daily"));
            clock.Minutes = 24 * 60;
            await a.SendAsync(email, "login", "daily");
            Assert.Equal(31, sender.Attempts);
        }
        finally
        {
            await CleanupAsync(email);
        }
    }

    [PostgreSqlTheory]
    [InlineData(true)]
    public async Task Concurrent_failures_across_challenges_exhaust_one_mailbox_budget(bool _)
    {
        await InstallMigrationTwiceAsync();
        var email = UniqueEmail();
        var now = DateTimeOffset.UtcNow;
        await using var first = CreateContext();
        await using var second = CreateContext();
        var a = CreateStore(first);
        var b = CreateStore(second);
        try
        {
            for (var i = 0; i < 3; i++)
            {
                var key = UniqueChallengeKey();
                var time = now.AddMinutes(i);
                Assert.Equal(EmailVerificationSendStatus.Reserved,
                    (await ReserveAsync(a, email, key, Code, DeterministicSalt(key), time)).Status);
                if (i < 2)
                {
                    await Task.WhenAll(Enumerable.Range(0, MaxAttempts).Select(async n =>
                        Assert.False(await (n % 2 == 0 ? a : b).TryMatchAsync(key, "wrong", time, MaxAttempts, true))));
                }
                Assert.False(await b.TryMatchAsync(key, Code, time, MaxAttempts, true));
            }
            var fresh = UniqueChallengeKey();
            now = now.AddHours(1);
            await ReserveAsync(a, email, fresh, Code, DeterministicSalt(fresh), now);
            Assert.True(await b.TryMatchAsync(fresh, Code, now, MaxAttempts, true));
        }
        finally
        {
            await CleanupAsync(email);
        }
    }

    private sealed class TestClock : TimeProvider
    {
        public int Minutes { get; set; }
        public override DateTimeOffset GetUtcNow() =>
            new DateTimeOffset(2030, 1, 2, 12, 0, 0, TimeSpan.Zero).AddMinutes(Minutes);
    }

    private sealed class TestSender : IEmailSender
    {
        public bool Fail { get; set; }
        public int Attempts { get; private set; }

        public Task SendAsync(string to, string subject, string textBody, CancellationToken ct = default)
        {
            Attempts++;
            return Fail ? Task.FromException(new IOException()) : Task.CompletedTask;
        }
    }

    private static Task<EmailVerificationSendReservation> ReserveAsync(
        EmailVerificationCodeStore store,
        string normalizedEmail,
        string challengeKey,
        string code,
        byte[] salt,
        DateTimeOffset now) =>
        store.TryReserveSendAsync(
            normalizedEmail,
            Purpose,
            challengeKey,
            code,
            salt,
            now,
            Lifetime,
            TimeSpan.FromMinutes(1),
            MaxAttempts,
            CancellationToken.None);

    private static async Task InstallMigrationTwiceAsync()
    {
        var scriptPath = FindMigrationScript();
        var script = await File.ReadAllTextAsync(scriptPath, CancellationToken.None);
        script += Environment.NewLine + await File.ReadAllTextAsync(
            Path.Combine(Path.GetDirectoryName(scriptPath)!, "20261226_01_email_verification_events.sql"));
        await using var connection = new NpgsqlConnection(ConnectionString());
        await connection.OpenAsync(CancellationToken.None);

        await ExecuteScriptAsync(connection, script);
        await ExecuteScriptAsync(connection, script);
    }

    private static async Task ExecuteScriptAsync(NpgsqlConnection connection, string script)
    {
        await using var command = new NpgsqlCommand(script, connection);
        await command.ExecuteNonQueryAsync(CancellationToken.None);
    }

    private static string FindMigrationScript()
    {
        for (var directory = new DirectoryInfo(AppContext.BaseDirectory);
             directory is not null;
             directory = directory.Parent)
        {
            var candidate = Path.Combine(
                directory.FullName,
                "database",
                "migrations",
                "20261205_01_email_verification_state.sql");
            if (File.Exists(candidate))
                return candidate;
        }

        throw new FileNotFoundException(
            "Could not locate 20261205_01_email_verification_state.sql.");
    }

    private static async Task<int> CountChallengesAsync(string normalizedEmail)
    {
        await using var connection = new NpgsqlConnection(ConnectionString());
        await connection.OpenAsync(CancellationToken.None);
        await using var command = new NpgsqlCommand(
            """
            SELECT COUNT(*)::integer
            FROM nexusauth.email_verification_challenges
            WHERE normalized_email = @normalized_email;
            """,
            connection);
        command.Parameters.AddWithValue("normalized_email", normalizedEmail);
        return (int)(await command.ExecuteScalarAsync(CancellationToken.None)
            ?? throw new InvalidOperationException("PostgreSQL did not return a challenge count."));
    }

    private static async Task SeedEmailVerificationCleanupRowsAsync(
        string staleEmail,
        string activeEmail,
        DateTimeOffset now)
    {
        var staleChallengeKey = UniqueChallengeKey();
        var activeChallengeKey = UniqueChallengeKey();
        var staleExpiresAt = now.AddMinutes(-1);
        var activeExpiresAt = now.AddMinutes(5);

        await SeedChallengeAsync(
            staleEmail,
            staleChallengeKey,
            staleExpiresAt,
            staleExpiresAt.Subtract(Lifetime));
        await SeedChallengeAsync(
            activeEmail,
            activeChallengeKey,
            activeExpiresAt,
            now);
    }

    private static async Task SeedChallengeAsync(
        string normalizedEmail,
        string challengeKey,
        DateTimeOffset expiresAt,
        DateTimeOffset createdAt)
    {
        await using var connection = new NpgsqlConnection(ConnectionString());
        await connection.OpenAsync(CancellationToken.None);
        await using var command = new NpgsqlCommand(
            """
            INSERT INTO nexusauth.email_verification_challenges (
                challenge_key,
                normalized_email,
                purpose,
                salt,
                code_hash,
                expires_at,
                failed_attempts,
                created_at
            )
            VALUES (
                @challenge_key,
                @normalized_email,
                @purpose,
                @salt,
                @code_hash,
                @expires_at,
                0,
                @created_at
            );
            """,
            connection);
        command.Parameters.AddWithValue("challenge_key", challengeKey);
        command.Parameters.AddWithValue("normalized_email", normalizedEmail);
        command.Parameters.AddWithValue("purpose", Purpose);
        command.Parameters.AddWithValue("salt", DeterministicSalt(challengeKey));
        command.Parameters.AddWithValue(
            "code_hash",
            SHA256.HashData(Encoding.UTF8.GetBytes(challengeKey)));
        command.Parameters.AddWithValue("expires_at", expiresAt);
        command.Parameters.AddWithValue("created_at", createdAt);
        await command.ExecuteNonQueryAsync(CancellationToken.None);
    }

    private static async Task CleanupAsync(string normalizedEmail)
    {
        await using var context = CreateContext();
        await context.Database.ExecuteSqlInterpolatedAsync($"""
            DELETE FROM nexusauth.email_verification_challenges
            WHERE normalized_email = {normalizedEmail};
            DELETE FROM nexusauth.email_verification_events
            WHERE email_hash = {SHA256.HashData(Encoding.UTF8.GetBytes(normalizedEmail))};
            """, CancellationToken.None);
    }

    private static EmailVerificationCodeStore CreateStore(AuthDbContext context) => new(context);

    private static AuthDbContext CreateContext()
    {
        return new AuthDbContext(new DbContextOptionsBuilder<AuthDbContext>()
            .UseNpgsql(ConnectionString())
            .Options);
    }

    private static string ConnectionString()
    {
        var connection = Environment.GetEnvironmentVariable(PostgreSqlTimestampTests.ConnectionVariable);
        if (string.IsNullOrWhiteSpace(connection))
            throw new InvalidOperationException("An isolated PostgreSQL test database is required.");

        var settings = new NpgsqlConnectionStringBuilder(connection);
        if (settings.Host is not "localhost" and not "127.0.0.1")
            throw new InvalidOperationException(
                "Email verification store tests require a local PostgreSQL database.");

        return connection;
    }

    private static string UniqueEmail() =>
        $"verification-{Guid.NewGuid():N}@example.test";

    private static string UniqueChallengeKey() =>
        Guid.NewGuid().ToString("N") + Guid.NewGuid().ToString("N");

    private static byte[] DeterministicSalt(string value) =>
        SHA256.HashData(Encoding.UTF8.GetBytes(value))[..16];

    private sealed class TestUnitOfWork(AuthDbContext context) : IUnitOfWork
    {
        public ILuckDbContext GetLuckDbContext() => context;

        public Task<int> CommitAsync(CancellationToken ct = default) =>
            context.SaveChangesAsync(ct);
    }
}
