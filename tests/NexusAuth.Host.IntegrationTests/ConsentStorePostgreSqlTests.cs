using Luck.Framework.UnitOfWorks;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using NexusAuth.Domain.AggregateRoots.Users;
using NexusAuth.Domain.Entities;
using NexusAuth.Domain.Repositories;
using NexusAuth.Persistence.Repositories;
using NexusAuth.Shared.OAuth;
using Npgsql;
using Xunit;
using AuthDbContext = NexusAuth.Persistence.DbContext;

namespace NexusAuth.Host.IntegrationTests;

public sealed class ConsentStorePostgreSqlTests
{
    [PostgreSqlTheory]
    [InlineData(true)]
    public async Task Outstanding_consent_quota_is_per_user_and_releases_on_denial(bool _)
    {
        await using var context = CreateContext();
        await using var transaction = await context.Database.BeginTransactionAsync();
        var store = CreateStore(context);
        var userId = Guid.NewGuid();
        var second = Guid.NewGuid();
        await CreateUserAsync(context, userId);
        await CreateUserAsync(context, second);
        var first = await store.CreateRequestAsync(userId, "?client_id=demo", default);
        for (var i = 1; i < ConsentStore.MaxOutstandingRequestsPerUser; ++i)
            await store.CreateRequestAsync(userId, "?client_id=demo", default);
        await Assert.ThrowsAsync<ConsentCapacityExceededException>(() => store.CreateRequestAsync(userId, "?client_id=demo", default));
        Assert.NotEmpty(await store.CreateRequestAsync(second, "?client_id=demo", default));
        Assert.True(await store.DenyRequestAsync(first, userId, default));
        Assert.NotEmpty(await store.CreateRequestAsync(userId, "?client_id=demo", default));
    }

    [Fact]
    public void Consent_store_is_auto_registered_from_the_persistence_assembly()
    {
        var services = AutoDependencyServices.Create();

        var descriptor = Assert.Single(services, item => !item.IsKeyedService
            && item.ServiceType == typeof(IConsentStore)
            && item.ImplementationType == typeof(ConsentStore));
        Assert.Equal(ServiceLifetime.Scoped, descriptor.Lifetime);
    }

    [Fact]
    public void Consent_grant_model_has_no_user_foreign_key()
    {
        using var context = CreateModelContext();
        var entity = context.Model.FindEntityType(typeof(ConsentGrant));
        Assert.NotNull(entity);
        Assert.DoesNotContain(
            entity.GetForeignKeys(),
            value => value.PrincipalEntityType.ClrType == typeof(User));
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task Request_approval_and_consumption_are_expiring_and_replay_safe(bool _)
    {
        await InstallUpgradeAsync();

        var userId = Guid.NewGuid();
        await using var setupContext = CreateContext();
        await CreateUserAsync(setupContext, userId);
        var store = CreateStore(setupContext);
        var requestId = await store.CreateRequestAsync(
            userId,
            "response_type=" + OAuthResponseTypes.Code + "&client_id=client&scope="
                + OidcScopes.OpenId + "%20" + OidcScopes.OfflineAccess,
            CancellationToken.None);

        var pending = await store.GetRequestAsync(requestId, userId, CancellationToken.None);
        Assert.NotNull(pending);
        Assert.False(pending.Remember);
        Assert.Null(await store.GetRequestAsync(requestId, Guid.NewGuid(), CancellationToken.None));

        await using var approveContext1 = CreateContext();
        await using var approveContext2 = CreateContext();
        var approvals = await Task.WhenAll(
            CreateStore(approveContext1).ApproveRequestAsync(
                requestId,
                userId,
                remember: true,
                CancellationToken.None),
            CreateStore(approveContext2).ApproveRequestAsync(
                requestId,
                userId,
                remember: true,
                CancellationToken.None));
        Assert.Single(approvals, approved => approved);

        await using var consumeContext1 = CreateContext();
        await using var consumeContext2 = CreateContext();
        var states = await Task.WhenAll(
            CreateStore(consumeContext1).ConsumeApprovedRequestAsync(
                requestId,
                userId,
                CancellationToken.None),
            CreateStore(consumeContext2).ConsumeApprovedRequestAsync(
                requestId,
                userId,
                CancellationToken.None));
        var consumed = Assert.Single(states, state => state is not null)!;
        Assert.Equal(pending.Query, consumed.Query);
        Assert.True(consumed.Remember);
        Assert.Null(await CreateStore(setupContext).ConsumeApprovedRequestAsync(
            requestId,
            userId,
            CancellationToken.None));

        var expiredId = await store.CreateRequestAsync(
            userId,
            "response_type=" + OAuthResponseTypes.Code + "&client_id=expired",
            CancellationToken.None);
        var expiredAt = DateTimeOffset.UtcNow.AddSeconds(-1);
        await setupContext.Database.ExecuteSqlInterpolatedAsync($"""
            UPDATE nexusauth.consent_requests
            SET created_at = {expiredAt.AddMinutes(-10)}, expires_at = {expiredAt}
            WHERE request_id_hash = {ConsentRequest.HashRequestId(expiredId)};
            """, CancellationToken.None);
        Assert.Null(await store.GetRequestAsync(
            expiredId,
            userId,
            CancellationToken.None));
        Assert.False(await store.ApproveRequestAsync(
            expiredId,
            userId,
            remember: false,
            CancellationToken.None));
        Assert.False(await store.DenyRequestAsync(
            expiredId,
            userId,
            CancellationToken.None));
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task Request_denial_is_user_bound_pending_only_and_terminal(bool _)
    {
        await InstallUpgradeAsync();

        var userId = Guid.NewGuid();
        await using var setupContext = CreateContext();
        await CreateUserAsync(setupContext, userId);
        var store = CreateStore(setupContext);
        var requestId = await store.CreateRequestAsync(
            userId,
            "client_id=client&redirect_uri=https%3A%2F%2Fclient.example%2Fcallback&state=state-123",
            CancellationToken.None);

        Assert.False(await store.DenyRequestAsync(
            requestId,
            Guid.NewGuid(),
            CancellationToken.None));

        await using var denyContext1 = CreateContext();
        await using var denyContext2 = CreateContext();
        var denials = await Task.WhenAll(
            CreateStore(denyContext1).DenyRequestAsync(
                requestId,
                userId,
                CancellationToken.None),
            CreateStore(denyContext2).DenyRequestAsync(
                requestId,
                userId,
                CancellationToken.None));
        Assert.Single(denials, denied => denied);

        await using var verificationContext = CreateContext();
        var request = await verificationContext.Set<ConsentRequest>()
            .SingleAsync(value => value.RequestIdHash == ConsentRequest.HashRequestId(requestId));
        Assert.Equal(ConsentRequestStatus.Denied, request.Status);
        Assert.Null(request.ApprovedAt);
        Assert.Null(request.ConsumedAt);
        Assert.Null(await CreateStore(verificationContext).GetRequestAsync(
            requestId,
            userId,
            CancellationToken.None));
        Assert.False(await CreateStore(verificationContext).ApproveRequestAsync(
            requestId,
            userId,
            remember: false,
            CancellationToken.None));
        Assert.False(await CreateStore(verificationContext).DenyRequestAsync(
            requestId,
            userId,
            CancellationToken.None));
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task Concurrent_approval_and_denial_only_one_wins(bool _)
    {
        await InstallUpgradeAsync();

        var userId = Guid.NewGuid();
        await using var setupContext = CreateContext();
        await CreateUserAsync(setupContext, userId);
        var requestId = await CreateStore(setupContext).CreateRequestAsync(
            userId,
            "client_id=client&scope=" + OidcScopes.OpenId,
            CancellationToken.None);

        await using var approveContext = CreateContext();
        await using var denyContext = CreateContext();
        var results = await Task.WhenAll(
            CreateStore(approveContext).ApproveRequestAsync(
                requestId,
                userId,
                remember: false,
                CancellationToken.None),
            CreateStore(denyContext).DenyRequestAsync(
                requestId,
                userId,
                CancellationToken.None));
        Assert.Single(results, succeeded => succeeded);

        await using var verificationContext = CreateContext();
        var request = await verificationContext.Set<ConsentRequest>()
            .SingleAsync(value => value.RequestIdHash == ConsentRequest.HashRequestId(requestId));
        Assert.Contains(
            request.Status,
            new[] { ConsentRequestStatus.Approved, ConsentRequestStatus.Denied });
        Assert.Equal(request.Status == ConsentRequestStatus.Approved, request.ApprovedAt.HasValue);
        Assert.Null(request.ConsumedAt);

        var oppositeResult = request.Status == ConsentRequestStatus.Approved
            ? await CreateStore(verificationContext).DenyRequestAsync(
                requestId,
                userId,
                CancellationToken.None)
            : await CreateStore(verificationContext).ApproveRequestAsync(
                requestId,
                userId,
                remember: false,
                CancellationToken.None);
        Assert.False(oppositeResult);
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task Grants_normalize_scope_and_match_claims_exactly_under_concurrent_writes(bool _)
    {
        await InstallUpgradeAsync();

        var userId = Guid.NewGuid();
        var clientId = $"client-{Guid.NewGuid():N}";
        const string claims = """{"id_token":{"email":{"essential":true}}}""";

        await using var writeContext1 = CreateContext();
        await using var writeContext2 = CreateContext();
        await CreateUserAsync(writeContext1, userId);
        await Task.WhenAll(
            CreateStore(writeContext1).SaveGrantAsync(
                userId,
                clientId,
                OidcScopes.OpenId + " " + OidcScopes.Profile + " read",
                claims,
                CancellationToken.None),
            CreateStore(writeContext2).SaveGrantAsync(
                userId,
                clientId,
                "read " + OidcScopes.OpenId + " " + OidcScopes.Profile + " " + OidcScopes.OpenId,
                claims,
                CancellationToken.None));

        await using var readContext = CreateContext();
        var store = CreateStore(readContext);
        Assert.Equal(1, await readContext.Set<ConsentGrant>()
            .CountAsync(grant => grant.UserId == userId && grant.ClientId == clientId,
                CancellationToken.None));
        Assert.True(await store.HasGrantAsync(
            userId,
            clientId,
            OidcScopes.Profile + " read " + OidcScopes.OpenId,
            claims,
            CancellationToken.None));
        Assert.False(await store.HasGrantAsync(
            userId,
            clientId,
            OidcScopes.Profile + " read OpenID",
            claims,
            CancellationToken.None));
        Assert.False(await store.HasGrantAsync(
            userId,
            clientId,
            OidcScopes.Profile + " read " + OidcScopes.OpenId + " " + OidcScopes.OfflineAccess,
            claims,
            CancellationToken.None));
        Assert.False(await store.HasGrantAsync(
            userId,
            clientId,
            OidcScopes.Profile + " read " + OidcScopes.OpenId,
            claims + " ",
            CancellationToken.None));
        Assert.False(await store.HasGrantAsync(
            userId,
            clientId,
            OidcScopes.Profile + " read " + OidcScopes.OpenId,
            null,
            CancellationToken.None));

        await store.SaveGrantAsync(
            userId,
            clientId,
            OidcScopes.OpenId,
            null,
            CancellationToken.None);
        Assert.True(await store.HasGrantAsync(
            userId,
            clientId,
            OidcScopes.OpenId,
            null,
            CancellationToken.None));
        Assert.False(await store.HasGrantAsync(
            userId,
            clientId,
            OidcScopes.OpenId,
            string.Empty,
            CancellationToken.None));

        var grants = await store.ListGrantsAsync(userId, CancellationToken.None);
        Assert.Collection(
            grants,
            grant =>
            {
                Assert.Equal(clientId, grant.ClientId);
                Assert.Equal("openid", grant.Scope);
                Assert.Null(grant.Claims);
            },
            grant =>
            {
                Assert.Equal(clientId, grant.ClientId);
                Assert.Equal("openid profile read", grant.Scope);
                Assert.Equal(claims, grant.Claims);
            });

        Assert.Equal(0, await store.RevokeGrantsAsync(
            Guid.NewGuid(),
            clientId,
            CancellationToken.None));
        Assert.Equal(2, await store.RevokeGrantsAsync(
            userId,
            clientId,
            CancellationToken.None));
        Assert.Empty(await store.ListGrantsAsync(userId, CancellationToken.None));
        Assert.Equal(0, await store.RevokeGrantsAsync(
            userId,
            clientId,
            CancellationToken.None));
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task User_repository_deletes_grants_without_a_database_foreign_key(bool _)
    {
        await InstallUpgradeAsync();

        var userId = Guid.NewGuid();
        var clientId = $"client-{Guid.NewGuid():N}";
        await using var context = CreateContext();
        await CreateUserAsync(context, userId);
        var store = CreateStore(context);
        await store.SaveGrantAsync(
            userId,
            clientId,
            OidcScopes.OpenId,
            null,
            CancellationToken.None);

        Assert.Equal(0, await GetConsentGrantForeignKeyCountAsync());

        var users = new UserRepository(new TestUnitOfWork(context));
        var user = await users.FindByIdAsync(userId, CancellationToken.None);
        Assert.NotNull(user);
        await users.DeleteAsync(user, CancellationToken.None);

        Assert.False(await context.Set<ConsentGrant>().AnyAsync(
            grant => grant.UserId == userId,
            CancellationToken.None));
        Assert.False(await context.Users.AnyAsync(
            value => value.Id == userId,
            CancellationToken.None));

        var missingUserId = Guid.NewGuid();
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            store.SaveGrantAsync(
                missingUserId,
                clientId,
                OidcScopes.OpenId,
                null,
                CancellationToken.None));
        Assert.False(await context.Set<ConsentGrant>().AnyAsync(
            grant => grant.UserId == missingUserId,
            CancellationToken.None));
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task Failed_grant_cleanup_rolls_back_the_user_delete(bool _)
    {
        await InstallUpgradeAsync();

        var userId = Guid.NewGuid();
        var clientId = $"client-{Guid.NewGuid():N}";
        var suffix = Guid.NewGuid().ToString("N");
        var functionName = $"reject_consent_grant_delete_{suffix}";
        var triggerName = $"trg_reject_consent_grant_delete_{suffix}";
        await using var context = CreateContext();
        await CreateUserAsync(context, userId);
        await CreateStore(context).SaveGrantAsync(
            userId,
            clientId,
            OidcScopes.OpenId,
            null,
            CancellationToken.None);

        try
        {
            await context.Database.ExecuteSqlRawAsync($"""
            CREATE FUNCTION nexusauth.{functionName}()
            RETURNS trigger
            LANGUAGE plpgsql
            AS $$
            BEGIN
                RAISE EXCEPTION 'forced consent grant delete failure';
            END;
            $$;

            CREATE TRIGGER {triggerName}
            BEFORE DELETE ON nexusauth.consent_grants
            FOR EACH ROW
            WHEN (OLD.user_id = '{userId:D}'::uuid)
            EXECUTE FUNCTION nexusauth.{functionName}();
            """, CancellationToken.None);

            var users = new UserRepository(new TestUnitOfWork(context));
            var user = await users.FindByIdAsync(userId, CancellationToken.None);
            Assert.NotNull(user);
            var exception = await Assert.ThrowsAsync<PostgresException>(() =>
                users.DeleteAsync(user, CancellationToken.None));
            Assert.Equal("P0001", exception.SqlState);
        }
        finally
        {
            await context.Database.ExecuteSqlRawAsync($"""
                DROP TRIGGER IF EXISTS {triggerName}
                    ON nexusauth.consent_grants;
                DROP FUNCTION IF EXISTS nexusauth.{functionName}();
                """, CancellationToken.None);
        }

        context.ChangeTracker.Clear();
        Assert.True(await context.Users.AnyAsync(user => user.Id == userId, CancellationToken.None));
        Assert.True(await context.Set<ConsentGrant>().AnyAsync(
            grant => grant.UserId == userId,
            CancellationToken.None));
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task Concurrent_user_delete_and_grant_save_cannot_create_an_orphan(bool _)
    {
        await InstallUpgradeAsync();

        var userId = Guid.NewGuid();
        var clientId = $"client-{Guid.NewGuid():N}";
        var lockKey = Random.Shared.Next(1, int.MaxValue);
        var suffix = Guid.NewGuid().ToString("N");
        var functionName = $"pause_consent_user_delete_{suffix}";
        var triggerName = $"trg_pause_consent_user_delete_{suffix}";
        var deleteApplicationName = $"consent-delete-{suffix}";
        var saveApplicationName = $"consent-save-{suffix}";
        await using var setupContext = CreateContext();
        await CreateUserAsync(setupContext, userId);

        await using var controlConnection = new NpgsqlConnection(ConnectionString());
        await controlConnection.OpenAsync(CancellationToken.None);
        await using (var lockCommand = new NpgsqlCommand(
            "SELECT pg_advisory_lock(@lock_key);",
            controlConnection))
        {
            lockCommand.Parameters.AddWithValue("lock_key", lockKey);
            await lockCommand.ExecuteNonQueryAsync(CancellationToken.None);
        }

        Task? deleteTask = null;
        Task? saveTask = null;
        try
        {
            await setupContext.Database.ExecuteSqlRawAsync($"""
                CREATE FUNCTION nexusauth.{functionName}()
                RETURNS trigger
                LANGUAGE plpgsql
                AS $$
                BEGIN
                    IF OLD.id = '{userId:D}'::uuid THEN
                        PERFORM pg_advisory_lock({lockKey});
                    END IF;
                    RETURN OLD;
                END;
                $$;

                CREATE TRIGGER {triggerName}
                BEFORE DELETE ON nexusauth.users
                FOR EACH ROW
                EXECUTE FUNCTION nexusauth.{functionName}();
                """, CancellationToken.None);

            await using var deleteContext = CreateContext(deleteApplicationName);
            var users = new UserRepository(new TestUnitOfWork(deleteContext));
            var user = await users.FindByIdAsync(userId, CancellationToken.None);
            Assert.NotNull(user);
            deleteTask = users.DeleteAsync(user, CancellationToken.None);
            await WaitForBackendLockWaitAsync(deleteApplicationName, CancellationToken.None);

            await using var saveContext = CreateContext(saveApplicationName);
            saveTask = CreateStore(saveContext).SaveGrantAsync(
                userId,
                clientId,
                OidcScopes.OpenId,
                null,
                CancellationToken.None);
            await WaitForBackendLockWaitAsync(saveApplicationName, CancellationToken.None);
            Assert.False(saveTask.IsCompleted);

            await using (var unlockCommand = new NpgsqlCommand(
                "SELECT pg_advisory_unlock(@lock_key);",
                controlConnection))
            {
                unlockCommand.Parameters.AddWithValue("lock_key", lockKey);
                Assert.True(Assert.IsType<bool>(
                    await unlockCommand.ExecuteScalarAsync(CancellationToken.None)));
            }

            await deleteTask.WaitAsync(TimeSpan.FromSeconds(5));
            await Assert.ThrowsAsync<InvalidOperationException>(
                () => saveTask.WaitAsync(TimeSpan.FromSeconds(5)));

            await using var verificationContext = CreateContext();
            Assert.False(await verificationContext.Users.AnyAsync(
                value => value.Id == userId,
                CancellationToken.None));
            Assert.False(await verificationContext.Set<ConsentGrant>().AnyAsync(
                grant => grant.UserId == userId,
                CancellationToken.None));
        }
        finally
        {
            await using (var unlockCommand = new NpgsqlCommand(
                "SELECT pg_advisory_unlock(@lock_key);",
                controlConnection))
            {
                unlockCommand.Parameters.AddWithValue("lock_key", lockKey);
                await unlockCommand.ExecuteScalarAsync(CancellationToken.None);
            }

            await WaitForTaskAsync(deleteTask);
            await WaitForTaskAsync(saveTask);
            await setupContext.Database.ExecuteSqlRawAsync($"""
                DROP TRIGGER IF EXISTS {triggerName}
                    ON nexusauth.users;
                DROP FUNCTION IF EXISTS nexusauth.{functionName}();
                """, CancellationToken.None);
        }
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task Consent_grant_user_constraint_migration_is_idempotent_and_preserves_orphans(bool _)
    {
        var database = await CreateIsolatedDatabaseAsync();
        try
        {
            await using var connection = new NpgsqlConnection(database.ConnectionString);
            await connection.OpenAsync(CancellationToken.None);
            await ExecuteScriptAsync(connection, """
                CREATE SCHEMA nexusauth;
                CREATE TABLE nexusauth.users (
                    id uuid NOT NULL,
                    CONSTRAINT pk_users PRIMARY KEY (id)
                );
                CREATE TABLE nexusauth.consent_grants (
                    id uuid NOT NULL,
                    user_id uuid NOT NULL,
                    client_id varchar(128) NOT NULL,
                    scope_normalized varchar(512) NOT NULL,
                    claims text,
                    claims_match_key varchar(65) NOT NULL,
                    created_at timestamptz NOT NULL,
                    CONSTRAINT pk_consent_grants PRIMARY KEY (id)
                );
                """);

            var retainedUserId = Guid.NewGuid();
            var orphanUserId = Guid.NewGuid();
            await InsertConsentGrantFixtureAsync(connection, retainedUserId, createUser: true);
            await InsertConsentGrantFixtureAsync(connection, orphanUserId, createUser: false);
            Assert.Equal(2, (await ReadGrantUserIdsAsync(connection)).Length);
            await ExecuteScriptAsync(connection, """
                ALTER TABLE nexusauth.consent_grants
                    ADD CONSTRAINT fk_consent_grants_user
                    FOREIGN KEY (user_id)
                    REFERENCES nexusauth.users (id)
                    ON DELETE CASCADE
                    NOT VALID;
                """);

            var migrationPath = FindMigrationScript();
            var migration = await File.ReadAllTextAsync(migrationPath, CancellationToken.None);
            await ExecuteScriptAsync(connection, migration);
            await ExecuteScriptAsync(connection, migration);

            Assert.Equal(
                new[] { retainedUserId, orphanUserId }.Order(),
                await ReadGrantUserIdsAsync(connection));
            Assert.Equal(0, await GetConsentGrantForeignKeyCountAsync(connection));
        }
        finally
        {
            await DropIsolatedDatabaseAsync(database);
        }
    }

    private static async Task InstallUpgradeAsync()
    {
        await using (var setupConnection = new NpgsqlConnection(ConnectionString()))
        {
            await setupConnection.OpenAsync(CancellationToken.None);
            await ExecuteScriptAsync(setupConnection, """
                CREATE SCHEMA IF NOT EXISTS nexusauth;
                CREATE TABLE IF NOT EXISTS nexusauth.users (
                    id uuid NOT NULL,
                    username varchar(100) NOT NULL,
                    external_id varchar(256),
                    password_hash varchar(256) NOT NULL,
                    email varchar(256),
                    phone_number varchar(20),
                    nickname varchar(100) NOT NULL,
                    given_name varchar(100),
                    family_name varchar(100),
                    middle_name varchar(100),
                    honorific_prefix varchar(50),
                    honorific_suffix varchar(50),
                    profile_url varchar(2048),
                    title varchar(256),
                    user_type varchar(100),
                    preferred_language varchar(35),
                    locale varchar(35),
                    timezone varchar(100),
                    gender smallint NOT NULL,
                    ethnicity varchar(50),
                    is_active boolean NOT NULL,
                    is_system_account boolean NOT NULL,
                    failed_login_attempts integer NOT NULL,
                    locked_until timestamptz,
                    token_invalid_before timestamptz,
                    created_at timestamptz NOT NULL,
                    updated_at timestamptz NOT NULL,
                    CONSTRAINT pk_users PRIMARY KEY (id)
                );

                ALTER TABLE nexusauth.users
                    ADD COLUMN IF NOT EXISTS external_id varchar(256),
                    ADD COLUMN IF NOT EXISTS email varchar(256),
                    ADD COLUMN IF NOT EXISTS phone_number varchar(20),
                    ADD COLUMN IF NOT EXISTS given_name varchar(100),
                    ADD COLUMN IF NOT EXISTS family_name varchar(100),
                    ADD COLUMN IF NOT EXISTS middle_name varchar(100),
                    ADD COLUMN IF NOT EXISTS honorific_prefix varchar(50),
                    ADD COLUMN IF NOT EXISTS honorific_suffix varchar(50),
                    ADD COLUMN IF NOT EXISTS profile_url varchar(2048),
                    ADD COLUMN IF NOT EXISTS title varchar(256),
                    ADD COLUMN IF NOT EXISTS user_type varchar(100),
                    ADD COLUMN IF NOT EXISTS preferred_language varchar(35),
                    ADD COLUMN IF NOT EXISTS locale varchar(35),
                    ADD COLUMN IF NOT EXISTS timezone varchar(100),
                    ADD COLUMN IF NOT EXISTS ethnicity varchar(50),
                    ADD COLUMN IF NOT EXISTS locked_until timestamptz,
                    ADD COLUMN IF NOT EXISTS token_invalid_before timestamptz;
                """);
        }

        var scriptPath = FindUpgradeScript();
        var script = await File.ReadAllTextAsync(scriptPath, CancellationToken.None);
        await using var connection = new NpgsqlConnection(ConnectionString());
        await connection.OpenAsync(CancellationToken.None);

        // Running twice proves the standalone upgrade can be reapplied.
        await ExecuteScriptAsync(connection, script);
        await ExecuteScriptAsync(connection, script);
    }

    private static async Task ExecuteScriptAsync(NpgsqlConnection connection, string script)
    {
        await using var command = new NpgsqlCommand(script, connection);
        await command.ExecuteNonQueryAsync(CancellationToken.None);
    }

    private static string FindUpgradeScript()
    {
        for (var directory = new DirectoryInfo(AppContext.BaseDirectory);
             directory is not null;
             directory = directory.Parent)
        {
            var candidate = Path.Combine(directory.FullName, "consent-store-upgrade.sql");
            if (File.Exists(candidate))
                return candidate;
        }

        throw new FileNotFoundException("Could not locate consent-store-upgrade.sql.");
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
                "20261205_02_consent_grants_user_fk.sql");
            if (File.Exists(candidate))
                return candidate;
        }

        throw new FileNotFoundException(
            "Could not locate 20261205_02_consent_grants_user_fk.sql.");
    }

    private static async Task CreateUserAsync(AuthDbContext context, Guid userId)
    {
        await context.Database.ExecuteSqlInterpolatedAsync($"""
            INSERT INTO nexusauth.users
                (id, username, password_hash, nickname, gender, is_active,
                    is_system_account, failed_login_attempts, created_at, updated_at)
            VALUES
                ({userId}, {"consent-test-" + userId.ToString("N")}, 'fixture-not-used',
                    'Consent test', 0, true, false, 0, now(), now())
            ON CONFLICT (id) DO NOTHING;
            """, CancellationToken.None);
    }

    private static async Task<int> GetConsentGrantForeignKeyCountAsync()
    {
        await using var connection = new NpgsqlConnection(ConnectionString());
        await connection.OpenAsync(CancellationToken.None);
        return await GetConsentGrantForeignKeyCountAsync(connection);
    }

    private static async Task<int> GetConsentGrantForeignKeyCountAsync(NpgsqlConnection connection)
    {
        await using var command = new NpgsqlCommand("""
            SELECT count(*)::integer
            FROM pg_constraint
            WHERE conname = 'fk_consent_grants_user'
              AND conrelid = 'nexusauth.consent_grants'::regclass;
            """, connection);
        return Assert.IsType<int>(await command.ExecuteScalarAsync(CancellationToken.None));
    }

    private static async Task WaitForBackendLockWaitAsync(
        string applicationName,
        CancellationToken ct)
    {
        await using var connection = new NpgsqlConnection(ConnectionString());
        await connection.OpenAsync(ct);
        await using var command = new NpgsqlCommand("""
            SELECT EXISTS (
                SELECT 1
                FROM pg_stat_activity
                WHERE application_name = @application_name
                  AND wait_event_type = 'Lock'
            );
            """, connection);
        command.Parameters.AddWithValue("application_name", applicationName);
        for (var attempt = 0; attempt < 200; attempt++)
        {
            if (Assert.IsType<bool>(await command.ExecuteScalarAsync(ct)))
                return;
            await Task.Delay(25, ct);
        }

        throw new TimeoutException(
            $"PostgreSQL backend '{applicationName}' did not wait for a lock.");
    }

    private static async Task WaitForTaskAsync(Task? task)
    {
        if (task is null)
            return;

        try
        {
            await task.WaitAsync(TimeSpan.FromSeconds(5));
        }
        catch
        {
            // Preserve the assertion that observed the original task failure.
        }
    }

    private static async Task InsertConsentGrantFixtureAsync(
        NpgsqlConnection connection,
        Guid userId,
        bool createUser)
    {
        if (createUser)
        {
            await using var user = new NpgsqlCommand("""
                INSERT INTO nexusauth.users (id)
                VALUES (@user_id);
                """, connection);
            user.Parameters.AddWithValue("user_id", userId);
            await user.ExecuteNonQueryAsync(CancellationToken.None);
        }

        await using var grant = new NpgsqlCommand("""
            INSERT INTO nexusauth.consent_grants
                (id, user_id, client_id, scope_normalized, claims, claims_match_key, created_at)
            VALUES
                (@id, @user_id, @client_id, 'openid', NULL, 'n', now());
            """, connection);
        grant.Parameters.AddWithValue("id", Guid.NewGuid());
        grant.Parameters.AddWithValue("user_id", userId);
        grant.Parameters.AddWithValue("client_id", $"client-{Guid.NewGuid():N}");
        await grant.ExecuteNonQueryAsync(CancellationToken.None);
    }

    private static async Task<Guid[]> ReadGrantUserIdsAsync(NpgsqlConnection connection)
    {
        await using var command = new NpgsqlCommand("""
            SELECT user_id
            FROM nexusauth.consent_grants
            ORDER BY user_id;
            """, connection);
        await using var reader = await command.ExecuteReaderAsync(CancellationToken.None);
        var userIds = new List<Guid>();
        while (await reader.ReadAsync(CancellationToken.None))
            userIds.Add(reader.GetGuid(0));
        return userIds.ToArray();
    }

    private static async Task<(string Name, string ConnectionString)> CreateIsolatedDatabaseAsync()
    {
        var admin = new NpgsqlConnectionStringBuilder(ConnectionString());
        admin.Pooling = false;
        var databaseName = $"nexusauth_consent_fk_{Guid.NewGuid():N}";
        await using var connection = new NpgsqlConnection(admin.ConnectionString);
        await connection.OpenAsync(CancellationToken.None);
        await using var command = new NpgsqlCommand($"CREATE DATABASE \"{databaseName}\";", connection);
        await command.ExecuteNonQueryAsync(CancellationToken.None);

        admin.Database = databaseName;
        return (databaseName, admin.ConnectionString);
    }

    private static async Task DropIsolatedDatabaseAsync((string Name, string ConnectionString) database)
    {
        var admin = new NpgsqlConnectionStringBuilder(ConnectionString());
        admin.Pooling = false;
        await using var connection = new NpgsqlConnection(admin.ConnectionString);
        await connection.OpenAsync(CancellationToken.None);
        await using var command = new NpgsqlCommand(
            $"DROP DATABASE IF EXISTS \"{database.Name}\" WITH (FORCE);",
            connection);
        await command.ExecuteNonQueryAsync(CancellationToken.None);
    }

    private static AuthDbContext CreateModelContext()
    {
        return new AuthDbContext(new DbContextOptionsBuilder<AuthDbContext>()
            .UseNpgsql("Host=127.0.0.1;Database=model")
            .Options);
    }

    private static ConsentStore CreateStore(AuthDbContext context) =>
        new(new TestUnitOfWork(context));

    private static AuthDbContext CreateContext(string? applicationName = null)
    {
        var connectionString = ConnectionString();
        if (applicationName is not null)
        {
            var settings = new NpgsqlConnectionStringBuilder(connectionString)
            {
                ApplicationName = applicationName,
            };
            connectionString = settings.ConnectionString;
        }

        return new AuthDbContext(new DbContextOptionsBuilder<AuthDbContext>()
            .UseNpgsql(connectionString)
            .Options);
    }

    private static string ConnectionString()
    {
        var connection = Environment.GetEnvironmentVariable(PostgreSqlTimestampTests.ConnectionVariable);
        if (string.IsNullOrWhiteSpace(connection))
            throw new InvalidOperationException("An isolated PostgreSQL test database is required.");

        var settings = new NpgsqlConnectionStringBuilder(connection);
        if (settings.Host is not "localhost" and not "127.0.0.1")
            throw new InvalidOperationException("Consent-store tests require a local PostgreSQL database.");

        return connection;
    }

    private sealed class TestUnitOfWork(AuthDbContext context) : IUnitOfWork
    {
        public ILuckDbContext GetLuckDbContext() => context;

        public Task<int> CommitAsync(CancellationToken ct = default) => context.SaveChangesAsync(ct);
    }
}
