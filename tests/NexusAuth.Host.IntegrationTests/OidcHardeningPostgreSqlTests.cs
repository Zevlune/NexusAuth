using System.Net;
using System.Text;
using System.Text.Json;
using Luck.Framework.UnitOfWorks;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using NexusAuth.Application.Services.ExternalIdentity;
using NexusAuth.Domain.AggregateRoots.ApiResources;
using NexusAuth.Domain.AggregateRoots.OAuthClients;
using NexusAuth.Domain.AggregateRoots.Users;
using NexusAuth.Domain.Entities;
using NexusAuth.Domain.Repositories;
using NexusAuth.Persistence.Repositories;
using NexusAuth.Shared.OAuth;
using Npgsql;
using Xunit;
using AuthDbContext = NexusAuth.Persistence.DbContext;

namespace NexusAuth.Host.IntegrationTests;

/// <summary>
/// Runs the new revocation/cleanup queries and the refresh reuse detection against PostgreSQL.
/// Requires NEXUSAUTH_TEST_POSTGRES_CONNECTION (an isolated *_utc_regression database).
/// </summary>
public sealed class OidcHardeningPostgreSqlTests
{
    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task Unremembered_refresh_grant_is_visible_until_family_revocation(bool _)
    {
        await using var context = CreateContext();
        await using var transaction = await context.Database.BeginTransactionAsync();
        var clientId = $"offline-{Guid.NewGuid():N}";
        var user = User.Create($"offline-{Guid.NewGuid():N}", "test-password", "Offline");
        var token = RefreshToken.Create(clientId, user.Id, "openid offline_access").Entity;
        context.AddRange(user, OAuthClient.Create(clientId, "Offline test"), token);
        await context.SaveChangesAsync();
        var unit = new TestUnitOfWork(context);
        var store = new ConsentStore(unit);
        var tokens = new RefreshTokenRepository(unit);
        Assert.Equal(clientId, Assert.Single(await store.ListGrantsAsync(user.Id, default)).ClientId);
        Assert.Empty(await store.ListGrantsAsync(Guid.NewGuid(), default));
        Assert.False(await store.HasGrantAsync(user.Id, clientId, token.Scope, null, default));
        var replacement = RefreshToken.Create(clientId, user.Id, token.Scope).Entity;
        Assert.NotNull(await tokens.RotateAsync(token.TokenHash, clientId, replacement));
        Assert.Equal(1, await tokens.RevokeAllForUserAndClientAsync(user.Id, clientId));
        Assert.Empty(await store.ListGrantsAsync(user.Id, default));
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task Grant_exchange_locks_user_security_state_until_transaction_finishes(bool _)
    {
        await using var context = CreateContext();
        var user = User.Create($"grant-lock-{Guid.NewGuid():N}", "test-password", "Grant lock");
        context.Add(user);
        await context.SaveChangesAsync();
        context.ChangeTracker.Clear();
        try
        {
            var exchange = new GrantExchangeTransaction(new TestUnitOfWork(context));
            await exchange.ExecuteAsync(async ct =>
            {
                Assert.NotNull(await exchange.LockUserAsync(user.Id, ct));
                await using var contender = new NpgsqlConnection(Connection());
                await contender.OpenAsync(ct);
                await using var command = contender.CreateCommand();
                command.CommandText = "SET lock_timeout = '250ms'; UPDATE nexusauth.users SET token_invalid_before = now() WHERE id = @id";
                command.Parameters.AddWithValue("id", user.Id);
                var failure = await Assert.ThrowsAsync<PostgresException>(() => command.ExecuteNonQueryAsync(ct));
                Assert.Equal(PostgresErrorCodes.LockNotAvailable, failure.SqlState);
                return (true, true);
            }, CancellationToken.None);
        }
        finally
        {
            context.ChangeTracker.Clear();
            await context.Set<User>().Where(item => item.Id == user.Id).ExecuteDeleteAsync();
        }
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task Failed_grant_exchange_rolls_back_consumption_and_refresh_issuance(bool _)
    {
        await using var context = CreateContext();
        var clientId = $"grant-rollback-{Guid.NewGuid():N}";
        var client = OAuthClient.Create(clientId, "Grant rollback test");
        var code = AuthorizationCode.Create(clientId, Guid.NewGuid(), "https://client.example/cb", OidcScopes.OpenId);
        context.AddRange(client, code.Entity);
        await context.SaveChangesAsync();
        context.ChangeTracker.Clear();
        try
        {
            var unitOfWork = new TestUnitOfWork(context);
            var exchange = new GrantExchangeTransaction(unitOfWork);
            var codes = new AuthorizationCodeRepository(unitOfWork);
            var refreshTokens = new RefreshTokenRepository(unitOfWork);
            var refresh = RefreshToken.Create(clientId, code.Entity.UserId, OidcScopes.OpenId);
            await exchange.ExecuteAsync(async ct =>
            {
                Assert.NotNull(await codes.ConsumeAsync(code.RawCode, clientId, ct));
                await refreshTokens.AddAsync(refresh.Entity, ct);
                return (false, false);
            }, CancellationToken.None);

            context.ChangeTracker.Clear();
            Assert.False((await codes.FindByCodeAsync(code.RawCode))!.IsUsed);
            Assert.Null(await refreshTokens.FindByTokenAsync(refresh.RawToken));
        }
        finally
        {
            context.ChangeTracker.Clear();
            await context.Set<OAuthClient>().Where(item => item.Id == client.Id).ExecuteDeleteAsync();
        }
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task Client_cleanup_queries_only_touch_the_target_client(bool _)
    {
        await using var context = CreateContext();
        await using var transaction = await context.Database.BeginTransactionAsync();
        var unitOfWork = new TestUnitOfWork(context);
        var target = $"target-{Guid.NewGuid():N}";
        var other = $"other-{Guid.NewGuid():N}";
        var user = Guid.NewGuid();
        var anotherUser = Guid.NewGuid();
        var targetClient = OAuthClient.Create(target, "Target client");
        var otherClient = OAuthClient.Create(other, "Other client");
        var targetResource = ApiResource.Create("target-resource", "Target resource", $"target-{Guid.NewGuid():N}.api");
        var otherResource = ApiResource.Create("other-resource", "Other resource", $"other-{Guid.NewGuid():N}.api");

        var targetTokens = new[] { RefreshToken.Create(target, user, OidcScopes.OpenId).Entity, RefreshToken.Create(target, user, OidcScopes.OpenId).Entity };
        var otherUserToken = RefreshToken.Create(target, anotherUser, OidcScopes.OpenId).Entity;
        var otherClientToken = RefreshToken.Create(other, user, OidcScopes.OpenId).Entity;
        var unusedCode = AuthorizationCode.Create(target, user, "https://client.example/cb", OidcScopes.OpenId).Entity;
        var otherCode = AuthorizationCode.Create(other, user, "https://client.example/cb", OidcScopes.OpenId).Entity;
        var pending = DeviceAuthorization.Create(target, OidcScopes.OpenId).Entity;
        var approved = DeviceAuthorization.Create(target, OidcScopes.OpenId).Entity;
        approved.Approve(user);
        var otherDevice = DeviceAuthorization.Create(other, OidcScopes.OpenId).Entity;
        var targetClientId = targetClient.Id;
        var otherClientId = otherClient.Id;
        context.AddRange(targetClient, otherClient, targetResource, otherResource);
        context.AddRange(targetTokens);
        context.AddRange(otherUserToken, otherClientToken, unusedCode, otherCode, pending, approved, otherDevice);
        context.AddRange(
            ClientApiResource.Create(targetClientId, targetResource.Id),
            ClientApiResource.Create(targetClientId, otherResource.Id),
            ClientApiResource.Create(otherClientId, otherResource.Id));
        await context.SaveChangesAsync();
        context.ChangeTracker.Clear();

        Assert.Equal(2, await new RefreshTokenRepository(unitOfWork).RevokeAllForUserAndClientAsync(user, target));
        Assert.Equal(1, await new AuthorizationCodeRepository(unitOfWork).InvalidateUnusedForClientAsync(target));
        Assert.Equal(2, await new DeviceAuthorizationRepository(unitOfWork).DenyOutstandingForClientAsync(target));
        await new ClientApiResourceRepository(unitOfWork).RemoveByClientIdAsync(targetClientId);

        var tokens = await context.Set<RefreshToken>().AsNoTracking()
            .Where(token => token.ClientId == target || token.ClientId == other).ToListAsync();
        Assert.All(tokens.Where(token => token.ClientId == target && token.UserId == user), token => Assert.True(token.IsRevoked));
        Assert.False(tokens.Single(token => token.Id == otherUserToken.Id).IsRevoked);
        Assert.False(tokens.Single(token => token.Id == otherClientToken.Id).IsRevoked);
        Assert.True((await context.Set<AuthorizationCode>().AsNoTracking().SingleAsync(code => code.Id == unusedCode.Id)).IsUsed);
        Assert.False((await context.Set<AuthorizationCode>().AsNoTracking().SingleAsync(code => code.Id == otherCode.Id)).IsUsed);
        var devices = await context.Set<DeviceAuthorization>().AsNoTracking()
            .Where(device => device.ClientId == target || device.ClientId == other).ToListAsync();
        Assert.All(devices.Where(device => device.ClientId == target), device => Assert.Equal(DeviceAuthorizationStatus.Denied, device.Status));
        Assert.Equal(DeviceAuthorizationStatus.Pending, devices.Single(device => device.Id == otherDevice.Id).Status);
        Assert.Equal(0, await context.Set<ClientApiResource>().CountAsync(association => association.ClientId == targetClientId));
        Assert.Equal(1, await context.Set<ClientApiResource>().CountAsync(association => association.ClientId == otherClientId));
        var clients = await context.OAuthClients.AsNoTracking()
            .Where(client => client.Id == targetClientId || client.Id == otherClientId)
            .ToDictionaryAsync(client => client.Id, client => client.AccessTokensInvalidBefore);
        Assert.NotNull(clients[targetClientId]);
        Assert.Null(clients[otherClientId]);
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task Replaying_a_rotated_refresh_token_revokes_its_descendant_in_the_real_host(bool _)
    {
        var clientId = $"miniapp-{Guid.NewGuid():N}";
        var appId = $"wx-{Guid.NewGuid():N}";
        using var baseFactory = new SyntheticHostWebApplicationFactory(Connection());
        using var factory = baseFactory.WithWebHostBuilder(builder => builder
            .UseEnvironment("Development")
            .UseTestSetting("Smtp:Enabled", "false")
            .UseTestSetting("WeChat:MiniProgram:Enabled", "true")
            .UseTestSetting("WeChat:MiniProgram:ClientId", clientId)
            .UseTestSetting("WeChat:MiniProgram:AppId", appId)
            .UseTestSetting("WeChat:MiniProgram:AppSecret", "test-secret")
            .ConfigureTestServices(services =>
            {
                var bootstrap = services.FirstOrDefault(value => value.ImplementationType == typeof(BootstrapAdminHostedService));
                if (bootstrap is not null) services.Remove(bootstrap);
                services.AddScoped(_ => CreateContext());
                services.AddScoped<IUnitOfWork>(provider => new TestUnitOfWork(provider.GetRequiredService<AuthDbContext>()));
                services.AddHttpClient(WeChatMiniProgramLoginService.HttpClientName)
                    .ConfigurePrimaryHttpMessageHandler(() => new StaticOpenIdHandler($"openid-{Guid.NewGuid():N}"));
            }));
        await using (var db = CreateContext())
        {
            db.Add(OAuthClient.Create(clientId, "Mini program", allowedScopes: [OidcScopes.OpenId, OidcScopes.Profile, OidcScopes.OfflineAccess],
                allowedGrantTypes: [OAuthGrantTypes.WeChatMiniProgram, OAuthGrantTypes.RefreshToken],
                tokenEndpointAuthMethod: OAuthClientAuthenticationMethods.None,
                requirePkce: false));
            await db.SaveChangesAsync();
        }

        using var client = factory.CreateClient();
        using var login = await client.PostAsync("/connect/token", Form(
            ("grant_type", OAuthGrantTypes.WeChatMiniProgram),
            ("client_id", clientId),
            ("code", "code-1"),
            ("scope", OidcScopes.OpenId + " " + OidcScopes.OfflineAccess)));
        Assert.Equal(HttpStatusCode.OK, login.StatusCode);
        var original = (await ReadAsync(login)).GetProperty("refresh_token").GetString()!;

        using var rotated = await client.PostAsync("/connect/token", Form(
            ("grant_type", OAuthGrantTypes.RefreshToken),
            ("client_id", clientId),
            ("refresh_token", original)));
        Assert.Equal(HttpStatusCode.OK, rotated.StatusCode);
        var descendant = (await ReadAsync(rotated)).GetProperty("refresh_token").GetString()!;

        await using (var db = CreateContext())
        {
            var parentHash = RefreshToken.Hash(original);
            var parent = await db.RefreshTokens.SingleAsync(token => token.TokenHash == parentHash);
            Set(db, parent, token => token.ExpiresAt, DateTimeOffset.UtcNow.AddDays(-10));
            var marker = await db.TokenBlacklistEntries.SingleAsync(entry =>
                entry.Jti == RefreshToken.BuildRotationMarkerJti(parentHash));
            Set(db, marker, entry => entry.ExpiresAt, DateTimeOffset.UtcNow.AddDays(-10));
            await db.SaveChangesAsync();

            await new AuthenticationDataCleanupRepository(new TestUnitOfWork(db)).CleanupAsync(
                DateTimeOffset.UtcNow,
                DateTimeOffset.UtcNow.AddDays(-7),
                DateTimeOffset.UtcNow.AddDays(-180),
                batchSize: 100,
                maxBatchesPerType: 10);

            Assert.True(await db.RefreshTokens.AnyAsync(token => token.Id == parent.Id));
            Assert.True(await db.TokenBlacklistEntries.AnyAsync(entry => entry.Jti == marker.Jti));
        }

        using var replay = await client.PostAsync("/connect/token", Form(
            ("grant_type", OAuthGrantTypes.RefreshToken),
            ("client_id", clientId),
            ("refresh_token", original)));
        Assert.Equal("invalid_grant", (await ReadAsync(replay)).GetProperty("error").GetString());

        using var afterReplay = await client.PostAsync("/connect/token", Form(
            ("grant_type", OAuthGrantTypes.RefreshToken),
            ("client_id", clientId),
            ("refresh_token", descendant)));
        Assert.Equal("invalid_grant", (await ReadAsync(afterReplay)).GetProperty("error").GetString());
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task Family_revocation_waiting_on_rotation_sees_the_committed_replacement(bool _)
    {
        var clientId = $"family-{Guid.NewGuid():N}";
        var userId = Guid.NewGuid();
        var original = RefreshToken.Create(clientId, userId, OidcScopes.OpenId).Entity;
        await using var rotation = CreateContext();
        rotation.AddRange(OAuthClient.Create(clientId, "Family test"), original);
        await rotation.SaveChangesAsync();
        await using var transaction = await rotation.Database.BeginTransactionAsync();
        var next = RefreshToken.Create(clientId, userId, original.Scope).Entity;
        Assert.NotNull(await new RefreshTokenRepository(new TestUnitOfWork(rotation))
            .RotateAsync(original.TokenHash, clientId, next));

        await using var revoke = CreateContext();
        await revoke.Database.OpenConnectionAsync();
        var pid = ((NpgsqlConnection)revoke.Database.GetDbConnection()).ProcessID;
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var pending = new RefreshTokenRepository(new TestUnitOfWork(revoke))
            .RevokeAllForUserAndClientAsync(userId, clientId, timeout.Token);
        // Wait for the second connection to block, not for an arbitrary delay.
        while (!await rotation.Database.SqlQuery<bool>(
            $"SELECT cardinality(pg_blocking_pids({pid})) > 0 AS \"Value\"").SingleAsync(timeout.Token))
        {
            Assert.False(pending.IsCompleted);
            await Task.Delay(10, timeout.Token);
        }
        await transaction.CommitAsync(timeout.Token);
        Assert.Equal(1, await pending);
        Assert.False(await revoke.RefreshTokens.AnyAsync(t => t.ClientId == clientId && !t.IsRevoked));
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task Concurrent_refresh_token_rotation_commits_one_replacement_and_marker(bool _)
    {
        var clientId = $"rotation-race-{Guid.NewGuid():N}";
        var userId = Guid.NewGuid();
        var original = RefreshToken.Create(clientId, userId, OidcScopes.OpenId).Entity;

        await using (var seed = CreateContext())
        {
            seed.Add(OAuthClient.Create(clientId, "Rotation race client"));
            seed.Add(original);
            await seed.SaveChangesAsync();
        }

        var firstReplacement = RefreshToken.Create(clientId, userId, OidcScopes.OpenId).Entity;
        var secondReplacement = RefreshToken.Create(clientId, userId, OidcScopes.OpenId).Entity;
        await using var firstContext = CreateContext();
        await using var secondContext = CreateContext();
        var results = await Task.WhenAll(
            new RefreshTokenRepository(new TestUnitOfWork(firstContext)).RotateAsync(
                original.TokenHash,
                clientId,
                firstReplacement),
            new RefreshTokenRepository(new TestUnitOfWork(secondContext)).RotateAsync(
                original.TokenHash,
                clientId,
                secondReplacement));

        Assert.Single(results, result => result is not null);
        Assert.Single(results, result => result is null);

        await using var verify = CreateContext();
        Assert.True((await verify.RefreshTokens.AsNoTracking().SingleAsync(token => token.Id == original.Id)).IsRevoked);
        Assert.Equal(
            1,
            await verify.RefreshTokens.CountAsync(token =>
                token.ClientId == clientId
                && token.UserId == userId
                && !token.IsRevoked));
        Assert.True(await verify.TokenBlacklistEntries.AnyAsync(entry =>
            entry.Jti == RefreshToken.BuildRotationMarkerJti(original.TokenHash)
            && entry.TokenType == RefreshToken.RotationMarkerTokenType));
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task Rotation_marker_failure_rolls_back_parent_revocation_and_replacement(bool _)
    {
        var clientId = $"rotation-failure-{Guid.NewGuid():N}";
        var userId = Guid.NewGuid();
        var original = RefreshToken.Create(clientId, userId, OidcScopes.OpenId).Entity;
        var replacement = RefreshToken.Create(clientId, userId, OidcScopes.OpenId).Entity;
        var conflictingMarker = TokenBlacklistEntry.Create(
            RefreshToken.BuildRotationMarkerJti(original.TokenHash),
            RefreshToken.RotationMarkerTokenType,
            userId.ToString(),
            original.ExpiresAt);

        await using (var seed = CreateContext())
        {
            seed.Add(OAuthClient.Create(clientId, "Rotation failure client"));
            seed.AddRange(original, conflictingMarker);
            await seed.SaveChangesAsync();
        }

        await using (var context = CreateContext())
        {
            var repository = new RefreshTokenRepository(new TestUnitOfWork(context));
            await Assert.ThrowsAsync<DbUpdateException>(() =>
                repository.RotateAsync(original.TokenHash, clientId, replacement));
        }

        await using var verify = CreateContext();
        Assert.False((await verify.RefreshTokens.AsNoTracking().SingleAsync(token => token.Id == original.Id)).IsRevoked);
        Assert.False(await verify.RefreshTokens.AnyAsync(token => token.Id == replacement.Id));
        Assert.Equal(
            1,
            await verify.TokenBlacklistEntries.CountAsync(entry =>
                entry.Jti == RefreshToken.BuildRotationMarkerJti(original.TokenHash)));
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task Authentication_data_cleanup_deletes_only_rows_past_their_retention(bool _)
    {
        var statements = new List<string>();
        await using var context = CreateContext(statements.Add);
        await using var transaction = await context.Database.BeginTransactionAsync();
        var unitOfWork = new TestUnitOfWork(context);
        var now = DateTimeOffset.UtcNow;
        var expired = now.AddDays(-10);
        var retained = now.AddDays(-1);
        var user = Guid.NewGuid();
        var cleanupClient = OAuthClient.Create("cleanup-client", "Cleanup client");

        var expiredCode = AuthorizationCode.Create("cleanup-client", user, "https://client.example/cb", OidcScopes.OpenId).Entity;
        var retainedCode = AuthorizationCode.Create("cleanup-client", user, "https://client.example/cb", OidcScopes.OpenId).Entity;
        Set(context, expiredCode, value => value.ExpiresAt, expired);
        Set(context, retainedCode, value => value.ExpiresAt, retained);

        var expiredRefresh = RefreshToken.Create("cleanup-client", user, OidcScopes.OpenId).Entity;
        var retainedRefresh = RefreshToken.Create("cleanup-client", user, OidcScopes.OpenId).Entity;
        Set(context, expiredRefresh, value => value.ExpiresAt, expired);
        Set(context, retainedRefresh, value => value.ExpiresAt, retained);

        var expiredDevice = DeviceAuthorization.Create("cleanup-client", OidcScopes.OpenId).Entity;
        var retainedDevice = DeviceAuthorization.Create("cleanup-client", OidcScopes.OpenId).Entity;
        Set(context, expiredDevice, value => value.ExpiresAt, expired);
        Set(context, retainedDevice, value => value.ExpiresAt, retained);

        var expiredBlacklist = TokenBlacklistEntry.Create($"old-{Guid.NewGuid():N}", "access_token", user.ToString(), expired);
        var retainedBlacklist = TokenBlacklistEntry.Create($"new-{Guid.NewGuid():N}", "access_token", user.ToString(), retained);

        var expiredChallenge = WebAuthnChallenge.Create(
            $"old-{Guid.NewGuid():N}",
            WebAuthnChallenge.AuthenticationPurpose,
            null,
            "{}",
            null,
            false,
            now.AddMinutes(5));
        var retainedChallenge = WebAuthnChallenge.Create(
            $"new-{Guid.NewGuid():N}",
            WebAuthnChallenge.AuthenticationPurpose,
            null,
            "{}",
            null,
            false,
            now.AddMinutes(5));
        Set(context, expiredChallenge, value => value.ExpiresAt, expired);
        Set(context, retainedChallenge, value => value.ExpiresAt, retained);

        var revokedSession = SsoSession.Create(user, TimeSpan.FromDays(30));
        var retainedSession = SsoSession.Create(user, TimeSpan.FromDays(30));
        Set(context, revokedSession, value => value.RevokedAt, expired);
        Set(context, retainedSession, value => value.ExpiresAt, now.AddDays(1));

        var expiredAudit = LoginAuditLog.Create("expired", user, "cleanup-client", true, null, "127.0.0.1", "test");
        var retainedAudit = LoginAuditLog.Create("retained", user, "cleanup-client", true, null, "127.0.0.1", "test");
        Set(context, expiredAudit, value => value.OccurredAt, now.AddDays(-181));
        Set(context, retainedAudit, value => value.OccurredAt, now.AddDays(-179));

        context.AddRange(
            cleanupClient,
            expiredCode,
            retainedCode,
            expiredRefresh,
            retainedRefresh,
            expiredDevice,
            retainedDevice,
            expiredBlacklist,
            retainedBlacklist,
            expiredChallenge,
            retainedChallenge,
            revokedSession,
            retainedSession,
            expiredAudit,
            retainedAudit);
        await context.SaveChangesAsync();
        context.ChangeTracker.Clear();

        var result = await new AuthenticationDataCleanupRepository(unitOfWork).CleanupAsync(
            now,
            now.AddDays(-7),
            now.AddDays(-180),
            batchSize: 10,
            maxBatchesPerType: 10);

        Assert.True(result.AuthorizationCodes >= 1);
        Assert.True(result.RefreshTokens >= 1);
        Assert.True(result.DeviceAuthorizations >= 1);
        Assert.True(result.TokenBlacklistEntries >= 1);
        Assert.True(result.WebAuthnChallenges >= 1);
        Assert.True(result.SsoSessions >= 1);
        Assert.True(result.LoginAuditLogs >= 1);
        var deleteStatements = statements
            .Where(statement => statement.Contains("DELETE FROM", StringComparison.Ordinal))
            .ToArray();
        // Other integration tests may leave additional expired rows, requiring
        // more than one bounded batch for a table.
        Assert.InRange(deleteStatements.Length, 7, 70);
        Assert.All(deleteStatements, statement => Assert.Contains("LIMIT", statement, StringComparison.Ordinal));
        Assert.False(await context.AuthorizationCodes.AnyAsync(value => value.Id == expiredCode.Id));
        Assert.True(await context.AuthorizationCodes.AnyAsync(value => value.Id == retainedCode.Id));
        Assert.False(await context.RefreshTokens.AnyAsync(value => value.Id == expiredRefresh.Id));
        Assert.True(await context.RefreshTokens.AnyAsync(value => value.Id == retainedRefresh.Id));
        Assert.False(await context.DeviceAuthorizations.AnyAsync(value => value.Id == expiredDevice.Id));
        Assert.True(await context.DeviceAuthorizations.AnyAsync(value => value.Id == retainedDevice.Id));
        Assert.False(await context.TokenBlacklistEntries.AnyAsync(value => value.Id == expiredBlacklist.Id));
        Assert.True(await context.TokenBlacklistEntries.AnyAsync(value => value.Id == retainedBlacklist.Id));
        Assert.False(await context.WebAuthnChallenges.AnyAsync(value => value.Id == expiredChallenge.Id));
        Assert.True(await context.WebAuthnChallenges.AnyAsync(value => value.Id == retainedChallenge.Id));
        Assert.False(await context.SsoSessions.AnyAsync(value => value.Id == revokedSession.Id));
        Assert.True(await context.SsoSessions.AnyAsync(value => value.Id == retainedSession.Id));
        Assert.False(await context.LoginAuditLogs.AnyAsync(value => value.Id == expiredAudit.Id));
        Assert.True(await context.LoginAuditLogs.AnyAsync(value => value.Id == retainedAudit.Id));
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task Device_authorization_try_add_recovers_from_a_user_code_unique_violation(bool _)
    {
        await using var context = CreateContext();
        await using var transaction = await context.Database.BeginTransactionAsync();
        var repository = new DeviceAuthorizationRepository(new TestUnitOfWork(context));
        var first = DeviceAuthorization.Create("cleanup-client", OidcScopes.OpenId).Entity;
        context.Add(first);
        await context.SaveChangesAsync();

        var duplicate = DeviceAuthorization.Create("cleanup-client", OidcScopes.OpenId).Entity;
        Set(context, duplicate, value => value.UserCode, first.UserCode);
        Set(context, duplicate, value => value.UserCodeNormalized, first.UserCodeNormalized);

        Assert.False(await repository.TryAddAsync(duplicate));

        var replacement = DeviceAuthorization.Create("cleanup-client", OidcScopes.OpenId).Entity;
        Assert.True(await repository.TryAddAsync(replacement));
    }

    private static FormUrlEncodedContent Form(params (string Key, string Value)[] values) =>
        new(values.Select(value => new KeyValuePair<string, string>(value.Key, value.Value)));

    private static async Task<JsonElement> ReadAsync(HttpResponseMessage response)
    {
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        return json.RootElement.Clone();
    }

    private static AuthDbContext CreateContext(Action<string>? log = null)
    {
        var builder = new DbContextOptionsBuilder<AuthDbContext>()
            .UseNpgsql(Connection());
        if (log is not null)
            builder.LogTo(log, [RelationalEventId.CommandExecuting]);
        return new AuthDbContext(builder.Options);
    }

    private static string Connection()
    {
        var connection = Environment.GetEnvironmentVariable(PostgreSqlTimestampTests.ConnectionVariable)!;
        var settings = new NpgsqlConnectionStringBuilder(connection);
        if (settings.Host is not "localhost" and not "127.0.0.1"
            || settings.Database?.EndsWith("_utc_regression", StringComparison.Ordinal) != true)
            throw new InvalidOperationException("A local isolated _utc_regression database is required.");
        return connection;
    }

    private static void Set<TEntity, TProperty>(
        AuthDbContext context,
        TEntity entity,
        System.Linq.Expressions.Expression<Func<TEntity, TProperty>> property,
        TProperty value)
        where TEntity : class
    {
        context.Entry(entity).Property(property).CurrentValue = value;
    }

    private sealed class TestUnitOfWork(AuthDbContext context) : IUnitOfWork
    {
        public ILuckDbContext GetLuckDbContext() => context;
        public Task<int> CommitAsync(CancellationToken ct = default) => context.SaveChangesAsync(ct);
    }

    private sealed class StaticOpenIdHandler(string openId) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(JsonSerializer.Serialize(new { openid = openId, session_key = "server-only" }), Encoding.UTF8, "application/json"),
            });
    }
}
