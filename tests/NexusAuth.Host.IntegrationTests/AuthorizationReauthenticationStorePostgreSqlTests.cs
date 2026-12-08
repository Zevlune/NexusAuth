using Luck.Framework.UnitOfWorks;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using NexusAuth.Domain.AggregateRoots.Users;
using NexusAuth.Domain.Entities;
using NexusAuth.Domain.Repositories;
using NexusAuth.Persistence.Repositories;
using Npgsql;
using Xunit;
using AuthDbContext = NexusAuth.Persistence.DbContext;

namespace NexusAuth.Host.IntegrationTests;

public sealed class AuthorizationReauthenticationStorePostgreSqlTests
{
    [Fact]
    public void Reauthentication_store_is_registered_as_scoped()
    {
        var services = AutoDependencyServices.Create();

        var descriptor = Assert.Single(services, item => !item.IsKeyedService
            && item.ServiceType == typeof(IAuthorizationReauthenticationStore)
            && item.ImplementationType == typeof(AuthorizationReauthenticationStore));
        Assert.Equal(ServiceLifetime.Scoped, descriptor.Lifetime);
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task Reauthentication_request_binds_one_session_and_consumes_once(bool _)
    {
        await InstallMigrationAsync();

        var userId = Guid.NewGuid();
        var authorizationRequest = "client_id=client&response_type=code&state="
            + Guid.NewGuid().ToString("N");

        await using var createContext = CreateContext();
        var creation = await CreateStore(createContext).CreateRequestAsync(
            authorizationRequest,
            CancellationToken.None);
        var requestId = creation.RawRequestId;
        var browserBindingToken = creation.RawBrowserBindingToken;

        Assert.False(await CreateStore(createContext).TryBindSessionAsync(
            requestId,
            authorizationRequest + "&prompt=login",
            userId,
            Guid.NewGuid(),
            browserBindingToken,
            CancellationToken.None));
        Assert.False(await CreateStore(createContext).TryBindSessionAsync(
            requestId,
            authorizationRequest,
            userId,
            Guid.NewGuid(),
            "wrong-browser-token",
            CancellationToken.None));

        var firstSessionId = Guid.NewGuid();
        var secondSessionId = Guid.NewGuid();
        await SeedSessionsAsync(
            createContext,
            creation.Entity.CreatedAt,
            (userId, firstSessionId),
            (userId, secondSessionId));
        await using var bindContext1 = CreateContext();
        await using var bindContext2 = CreateContext();
        var bindings = await Task.WhenAll(
            CreateStore(bindContext1).TryBindSessionAsync(
                requestId,
                authorizationRequest,
                userId,
                firstSessionId,
                browserBindingToken,
                CancellationToken.None),
            CreateStore(bindContext2).TryBindSessionAsync(
                requestId,
                authorizationRequest,
                userId,
                secondSessionId,
                browserBindingToken,
                CancellationToken.None));
        Assert.Single(bindings, bound => bound);

        var boundSessionId = bindings[0] ? firstSessionId : secondSessionId;
        Assert.True(await CreateStore(createContext).TryBindSessionAsync(
            requestId,
            authorizationRequest,
            userId,
            boundSessionId,
            browserBindingToken,
            CancellationToken.None));

        await using var consumeContext1 = CreateContext();
        await using var consumeContext2 = CreateContext();
        Assert.False(await CreateStore(consumeContext1).ConsumeAsync(
            requestId,
            authorizationRequest,
            userId,
            boundSessionId,
            "wrong-browser-token",
            CancellationToken.None));
        var consumptions = await Task.WhenAll(
            CreateStore(consumeContext1).ConsumeAsync(
                requestId,
                authorizationRequest,
                userId,
                boundSessionId,
                browserBindingToken,
                CancellationToken.None),
            CreateStore(consumeContext2).ConsumeAsync(
                requestId,
                authorizationRequest,
                userId,
                boundSessionId,
                browserBindingToken,
                CancellationToken.None));
        Assert.Single(consumptions, consumed => consumed);

        Assert.False(await CreateStore(createContext).TryBindSessionAsync(
            requestId,
            authorizationRequest,
            userId,
            boundSessionId,
            browserBindingToken,
            CancellationToken.None));
        Assert.False(await CreateStore(createContext).ConsumeAsync(
            requestId,
            authorizationRequest,
            userId,
            boundSessionId,
            browserBindingToken,
            CancellationToken.None));
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task Session_creation_must_be_strictly_after_the_transaction_at_database_precision(bool _)
    {
        await InstallMigrationAsync();

        const string authorizationRequest = "client_id=precision&response_type=code&scope=openid";
        await using var context = CreateContext();
        var creation = await CreateStore(context).CreateRequestAsync(
            authorizationRequest,
            CancellationToken.None);

        var second = DateTimeOffset.UtcNow;
        var transactionCreatedAt = new DateTimeOffset(
            second.Year,
            second.Month,
            second.Day,
            second.Hour,
            second.Minute,
            second.Second,
            500,
            TimeSpan.Zero);
        await context.Database.ExecuteSqlInterpolatedAsync($"""
            UPDATE nexusauth.authorization_reauthentication_requests
            SET created_at = {transactionCreatedAt},
                authenticated_after = {transactionCreatedAt},
                expires_at = {transactionCreatedAt.AddMinutes(10)}
            WHERE request_id_hash = {
                AuthorizationReauthenticationRequest.HashIdentifier(creation.RawRequestId)
            };
            """, CancellationToken.None);

        var userId = Guid.NewGuid();
        var oldSessionId = Guid.NewGuid();
        var newSessionId = Guid.NewGuid();
        await SeedSessionsAsync(
            context,
            transactionCreatedAt,
            (userId, oldSessionId),
            (userId, newSessionId));
        await context.Database.ExecuteSqlInterpolatedAsync($"""
            UPDATE nexusauth.sso_sessions
            SET created_at = {transactionCreatedAt.AddMilliseconds(-200)}
            WHERE id = {oldSessionId};

            UPDATE nexusauth.sso_sessions
            SET created_at = {transactionCreatedAt.AddMilliseconds(200)}
            WHERE id = {newSessionId};
            """, CancellationToken.None);

        Assert.False(await CreateStore(context).TryBindSessionAsync(
            creation.RawRequestId,
            authorizationRequest,
            userId,
            oldSessionId,
            creation.RawBrowserBindingToken,
            CancellationToken.None));
        Assert.True(await CreateStore(context).TryBindSessionAsync(
            creation.RawRequestId,
            authorizationRequest,
            userId,
            newSessionId,
            creation.RawBrowserBindingToken,
            CancellationToken.None));
        Assert.True(await CreateStore(context).ConsumeAsync(
            creation.RawRequestId,
            authorizationRequest,
            userId,
            newSessionId,
            creation.RawBrowserBindingToken,
            CancellationToken.None));
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task Expired_reauthentication_request_cannot_be_bound_or_consumed(bool _)
    {
        await InstallMigrationAsync();

        var userId = Guid.NewGuid();
        var sessionId = Guid.NewGuid();
        const string authorizationRequest = "client_id=expired&response_type=code&scope=openid";

        await using var context = CreateContext();
        var creation = await CreateStore(context).CreateRequestAsync(
            authorizationRequest,
            CancellationToken.None);
        var requestId = creation.RawRequestId;
        var expiredAt = DateTimeOffset.UtcNow.AddSeconds(-1);
        await context.Database.ExecuteSqlInterpolatedAsync($"""
            UPDATE nexusauth.authorization_reauthentication_requests
            SET created_at = {expiredAt.AddMinutes(-10)}, expires_at = {expiredAt}
            WHERE request_id_hash = {
                AuthorizationReauthenticationRequest.HashIdentifier(requestId)
            };
            """, CancellationToken.None);

        Assert.False(await CreateStore(context).TryBindSessionAsync(
            requestId,
            authorizationRequest,
            userId,
            sessionId,
            creation.RawBrowserBindingToken,
            CancellationToken.None));
        Assert.False(await CreateStore(context).ConsumeAsync(
            requestId,
            authorizationRequest,
            userId,
            sessionId,
            creation.RawBrowserBindingToken,
            CancellationToken.None));
    }

    private static async Task SeedSessionsAsync(
        AuthDbContext context,
        DateTimeOffset transactionCreatedAt,
        params (Guid UserId, Guid SessionId)[] sessions)
    {
        foreach (var group in sessions.GroupBy(item => item.UserId))
        {
            var user = User.Create(
                $"reauth-{group.Key:N}",
                "Test-password-only-123!",
                "Reauthentication test");
            context.Add(user);
            await context.SaveChangesAsync();
            await context.Database.ExecuteSqlInterpolatedAsync($"""
                UPDATE nexusauth.users
                SET id = {group.Key}
                WHERE id = {user.Id};
                """, CancellationToken.None);
        }

        context.ChangeTracker.Clear();
        foreach (var (userId, sessionId) in sessions)
        {
            var session = SsoSession.Create(userId, TimeSpan.FromHours(1));
            context.Add(session);
            await context.SaveChangesAsync();
            await context.Database.ExecuteSqlInterpolatedAsync($"""
                UPDATE nexusauth.sso_sessions
                SET id = {sessionId},
                    created_at = {transactionCreatedAt.AddSeconds(1)}
                WHERE id = {session.Id};
                """, CancellationToken.None);
        }
        context.ChangeTracker.Clear();
    }

    private static async Task InstallMigrationAsync()
    {
        var scriptPath = FindMigrationScript();
        var script = await File.ReadAllTextAsync(scriptPath, CancellationToken.None);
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
                "20261205_01_authorization_reauthentication.sql");
            if (File.Exists(candidate))
                return candidate;
        }

        throw new FileNotFoundException(
            "Could not locate 20261205_01_authorization_reauthentication.sql.");
    }

    private static AuthorizationReauthenticationStore CreateStore(AuthDbContext context) =>
        new(new TestUnitOfWork(context));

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
                "Reauthentication-store tests require a local PostgreSQL database.");

        return connection;
    }

    private sealed class TestUnitOfWork(AuthDbContext context) : IUnitOfWork
    {
        public ILuckDbContext GetLuckDbContext() => context;

        public Task<int> CommitAsync(CancellationToken ct = default) => context.SaveChangesAsync(ct);
    }
}
