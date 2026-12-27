using System.Data.Common;
using Luck.Framework.UnitOfWorks;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using NexusAuth.Domain.AggregateRoots.ApiResources;
using NexusAuth.Domain.AggregateRoots.OAuthClients;
using NexusAuth.Domain.AggregateRoots.Users;
using NexusAuth.Domain.Entities;
using NexusAuth.Persistence.Repositories;
using NexusAuth.Shared.OAuth;
using Npgsql;
using Xunit;
using AuthDbContext = NexusAuth.Persistence.DbContext;

namespace NexusAuth.Host.IntegrationTests;

/// <summary>
/// Exercises resource/client deletion against the real PostgreSQL constraints.
/// Requires NEXUSAUTH_TEST_POSTGRES_CONNECTION to point at a local *_utc_regression database.
/// </summary>
public sealed class ResourceLifecyclePostgreSqlTests
{
    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task Deleting_a_resource_clears_every_client_audience_and_recreation_does_not_restore_it(bool _)
    {
        await using var context = CreateContext();
        await using var transaction = await context.Database.BeginTransactionAsync();

        var suffix = Guid.NewGuid().ToString("N");
        var audience = $"resource-{suffix}.api";
        var otherAudience = $"other-{suffix}.api";
        var resource = ApiResource.Create($"resource-{suffix}", "Resource", audience);
        var assignedClient = OAuthClient.Create(
            $"assigned-{suffix}",
            "Assigned client",
            allowedScopes: [OidcScopes.OpenId, audience]);
        var legacyClient = OAuthClient.Create(
            $"legacy-{suffix}",
            "Legacy client",
            allowedScopes: [audience]);
        var unrelatedClient = OAuthClient.Create(
            $"unrelated-{suffix}",
            "Unrelated client",
            allowedScopes: [otherAudience]);

        context.AddRange(resource, assignedClient, legacyClient, unrelatedClient);
        context.Add(ClientApiResource.Create(assignedClient.Id, resource.Id));
        await context.SaveChangesAsync();
        context.ChangeTracker.Clear();

        var resourceRepository = new ApiResourceRepository(new TestUnitOfWork(context));
        var persistedResource = await context.ApiResources.SingleAsync(value => value.Id == resource.Id);
        await resourceRepository.DeleteAsync(persistedResource);
        context.ChangeTracker.Clear();

        Assert.False(await context.ApiResources.AnyAsync(value => value.Id == resource.Id));
        Assert.False(await context.ClientApiResources.AnyAsync(value => value.ApiResourceId == resource.Id));

        var clientsAfterDelete = await context.OAuthClients
            .AsNoTracking()
            .Where(value => value.Id == assignedClient.Id
                || value.Id == legacyClient.Id
                || value.Id == unrelatedClient.Id)
            .ToDictionaryAsync(value => value.Id, value => new
            {
                value.AllowedScopes,
                value.AccessTokensInvalidBefore,
            });
        Assert.DoesNotContain(audience, clientsAfterDelete[assignedClient.Id].AllowedScopes);
        Assert.DoesNotContain(audience, clientsAfterDelete[legacyClient.Id].AllowedScopes);
        Assert.Equal([otherAudience], clientsAfterDelete[unrelatedClient.Id].AllowedScopes);
        Assert.NotNull(clientsAfterDelete[assignedClient.Id].AccessTokensInvalidBefore);
        Assert.NotNull(clientsAfterDelete[legacyClient.Id].AccessTokensInvalidBefore);
        Assert.Null(clientsAfterDelete[unrelatedClient.Id].AccessTokensInvalidBefore);

        // Reusing an audience after deletion must not inherit an old client's authorization.
        var replacement = ApiResource.Create($"replacement-{suffix}", "Replacement", audience);
        context.Add(replacement);
        await context.SaveChangesAsync();
        context.ChangeTracker.Clear();

        var scopesAfterRecreate = (await context.OAuthClients
            .AsNoTracking()
            .Where(value => value.Id == assignedClient.Id
                || value.Id == legacyClient.Id
                || value.Id == unrelatedClient.Id)
            .Select(value => value.AllowedScopes)
            .ToListAsync())
            .SelectMany(value => value)
            .ToList();
        Assert.DoesNotContain(audience, scopesAfterRecreate);
        Assert.False(await context.ClientApiResources.AnyAsync(value => value.ApiResourceId == replacement.Id));
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task Deleting_a_resource_revokes_matching_authorization_records_without_touching_other_audiences(bool _)
    {
        await using var context = CreateContext();
        await using var transaction = await context.Database.BeginTransactionAsync();

        var suffix = Guid.NewGuid().ToString("N");
        var audience = $"resource-{suffix}.api";
        var nearAudience = $"{audience}.other";
        var resource = ApiResource.Create($"resource-{suffix}", "Resource", audience);
        var client = OAuthClient.Create(
            $"client-{suffix}",
            "Resource client",
            allowedScopes: [OidcScopes.OpenId, audience, nearAudience]);
        var userId = Guid.NewGuid();
        var targetRefresh = RefreshToken.Create(
            client.ClientId,
            userId,
            $"{OidcScopes.OpenId}   {audience}").Entity;
        var unrelatedRefresh = RefreshToken.Create(
            client.ClientId,
            userId,
            $"{OidcScopes.OpenId} {nearAudience}").Entity;
        var targetCode = AuthorizationCode.Create(
            client.ClientId,
            userId,
            "https://client.example.test/callback",
            $"{OidcScopes.OpenId} {audience}").Entity;
        var unrelatedCode = AuthorizationCode.Create(
            client.ClientId,
            userId,
            "https://client.example.test/callback",
            $"{OidcScopes.OpenId} {nearAudience}").Entity;
        var targetPendingDevice = DeviceAuthorization.Create(
            client.ClientId,
            $"{OidcScopes.OpenId} {audience}").Entity;
        var targetApprovedDevice = DeviceAuthorization.Create(
            client.ClientId,
            audience).Entity;
        targetApprovedDevice.Approve(userId);
        var unrelatedDevice = DeviceAuthorization.Create(
            client.ClientId,
            $"{OidcScopes.OpenId} {nearAudience}").Entity;
        var targetConsent = ConsentGrant.Create(
            userId,
            client.ClientId,
            $"{OidcScopes.OpenId} {OidcScopes.Profile} {audience}",
            claims: null);
        var unrelatedConsent = ConsentGrant.Create(
            userId,
            client.ClientId,
            $"{OidcScopes.OpenId} {nearAudience}",
            claims: null);
        var standardConsent = ConsentGrant.Create(
            userId,
            client.ClientId,
            OidcScopes.OpenId,
            claims: null);

        context.AddRange(
            resource,
            client,
            targetRefresh,
            unrelatedRefresh,
            targetCode,
            unrelatedCode,
            targetPendingDevice,
            targetApprovedDevice,
            unrelatedDevice,
            targetConsent,
            unrelatedConsent,
            standardConsent);
        context.Add(ClientApiResource.Create(client.Id, resource.Id));
        await context.SaveChangesAsync();
        context.ChangeTracker.Clear();

        var persistedResource = await context.ApiResources.SingleAsync(value => value.Id == resource.Id);
        await new ApiResourceRepository(new TestUnitOfWork(context)).DeleteAsync(persistedResource);
        context.ChangeTracker.Clear();

        Assert.False(await context.ApiResources.AnyAsync(value => value.Id == resource.Id));
        Assert.False(await context.ClientApiResources.AnyAsync(value => value.ApiResourceId == resource.Id));

        var storedClient = await context.OAuthClients
            .AsNoTracking()
            .SingleAsync(value => value.Id == client.Id);
        Assert.DoesNotContain(audience, storedClient.AllowedScopes);
        Assert.Contains(nearAudience, storedClient.AllowedScopes);
        Assert.Contains(OidcScopes.OpenId, storedClient.AllowedScopes);

        var refreshStates = await context.RefreshTokens
            .AsNoTracking()
            .Where(value => value.Id == targetRefresh.Id || value.Id == unrelatedRefresh.Id)
            .ToDictionaryAsync(value => value.Id, value => value.IsRevoked);
        Assert.True(refreshStates[targetRefresh.Id]);
        Assert.False(refreshStates[unrelatedRefresh.Id]);

        var codeStates = await context.AuthorizationCodes
            .AsNoTracking()
            .Where(value => value.Id == targetCode.Id || value.Id == unrelatedCode.Id)
            .ToDictionaryAsync(value => value.Id, value => value.IsUsed);
        Assert.True(codeStates[targetCode.Id]);
        Assert.False(codeStates[unrelatedCode.Id]);

        var deviceStates = await context.DeviceAuthorizations
            .AsNoTracking()
            .Where(value => value.Id == targetPendingDevice.Id
                || value.Id == targetApprovedDevice.Id
                || value.Id == unrelatedDevice.Id)
            .ToDictionaryAsync(value => value.Id, value => value.Status);
        Assert.Equal(DeviceAuthorizationStatus.Denied, deviceStates[targetPendingDevice.Id]);
        Assert.Equal(DeviceAuthorizationStatus.Denied, deviceStates[targetApprovedDevice.Id]);
        Assert.Equal(DeviceAuthorizationStatus.Pending, deviceStates[unrelatedDevice.Id]);

        var remainingConsentIds = await context.Set<ConsentGrant>()
            .AsNoTracking()
            .Where(value => value.Id == targetConsent.Id
                || value.Id == unrelatedConsent.Id
                || value.Id == standardConsent.Id)
            .Select(value => value.Id)
            .ToListAsync();
        Assert.DoesNotContain(targetConsent.Id, remainingConsentIds);
        Assert.Contains(unrelatedConsent.Id, remainingConsentIds);
        Assert.Contains(standardConsent.Id, remainingConsentIds);

        var replacement = ApiResource.Create($"replacement-{suffix}", "Replacement", audience);
        context.Add(replacement);
        var clientForReassignment = await context.OAuthClients.SingleAsync(value => value.Id == client.Id);
        clientForReassignment.Update(allowedScopes: [.. clientForReassignment.AllowedScopes, audience]);
        context.Add(ClientApiResource.Create(client.Id, replacement.Id));
        await context.SaveChangesAsync();
        context.ChangeTracker.Clear();

        Assert.True(await context.ApiResources.AnyAsync(value => value.Id == replacement.Id));
        Assert.True(await context.ClientApiResources.AnyAsync(value =>
            value.ClientId == client.Id && value.ApiResourceId == replacement.Id));
        Assert.Contains(
            audience,
            (await context.OAuthClients.AsNoTracking().SingleAsync(value => value.Id == client.Id)).AllowedScopes);
        Assert.True((await context.RefreshTokens
            .AsNoTracking()
            .SingleAsync(value => value.Id == targetRefresh.Id)).IsRevoked);
        Assert.False(await context.Set<ConsentGrant>().AnyAsync(value => value.Id == targetConsent.Id));
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task A_failed_resource_delete_rolls_back_scope_and_authorization_cleanup(bool _)
    {
        var suffix = Guid.NewGuid().ToString("N");
        var audience = $"rollback-{suffix}.api";
        var resource = ApiResource.Create($"rollback-{suffix}", "Rollback resource", audience);
        var client = OAuthClient.Create(
            $"rollback-client-{suffix}",
            "Rollback client",
            allowedScopes: [OidcScopes.OpenId, audience]);
        var userId = Guid.NewGuid();
        var refreshToken = RefreshToken.Create(
            client.ClientId,
            userId,
            $"{OidcScopes.OpenId} {audience}").Entity;
        var authorizationCode = AuthorizationCode.Create(
            client.ClientId,
            userId,
            "https://client.example.test/callback",
            audience).Entity;
        var deviceAuthorization = DeviceAuthorization.Create(client.ClientId, audience).Entity;
        var consentGrant = ConsentGrant.Create(
            userId,
            client.ClientId,
            $"{OidcScopes.OpenId} {audience}",
            claims: null);

        await using (var setupContext = CreateContext())
        {
            setupContext.AddRange(
                resource,
                client,
                refreshToken,
                authorizationCode,
                deviceAuthorization,
                consentGrant);
            setupContext.Add(ClientApiResource.Create(client.Id, resource.Id));
            await setupContext.SaveChangesAsync();
        }

        try
        {
            await using (var deleteContext = CreateContext(new ResourceDeleteFailureInterceptor()))
            {
                var persistedResource = await deleteContext.ApiResources
                    .SingleAsync(value => value.Id == resource.Id);
                var exception = await Assert.ThrowsAsync<DbUpdateException>(() =>
                    new ApiResourceRepository(new TestUnitOfWork(deleteContext))
                        .DeleteAsync(persistedResource));
                var inner = Assert.IsType<InvalidOperationException>(exception.InnerException);
                Assert.Contains("forced resource delete failure", inner.Message);
            }

            await using var verificationContext = CreateContext();
            Assert.True(await verificationContext.ApiResources.AnyAsync(value => value.Id == resource.Id));
            Assert.True(await verificationContext.ClientApiResources.AnyAsync(value =>
                value.ClientId == client.Id && value.ApiResourceId == resource.Id));

            var storedClient = await verificationContext.OAuthClients
                .AsNoTracking()
                .SingleAsync(value => value.Id == client.Id);
            Assert.Contains(audience, storedClient.AllowedScopes);
            Assert.False((await verificationContext.RefreshTokens
                .AsNoTracking()
                .SingleAsync(value => value.Id == refreshToken.Id)).IsRevoked);
            Assert.False((await verificationContext.AuthorizationCodes
                .AsNoTracking()
                .SingleAsync(value => value.Id == authorizationCode.Id)).IsUsed);
            Assert.Equal(
                DeviceAuthorizationStatus.Pending,
                (await verificationContext.DeviceAuthorizations
                    .AsNoTracking()
                    .SingleAsync(value => value.Id == deviceAuthorization.Id)).Status);
            Assert.True(await verificationContext.Set<ConsentGrant>()
                .AnyAsync(value => value.Id == consentGrant.Id));
        }
        finally
        {
            await using var cleanupContext = CreateContext();
            await cleanupContext.Set<ConsentGrant>()
                .Where(value => value.Id == consentGrant.Id)
                .ExecuteDeleteAsync();
            await cleanupContext.DeviceAuthorizations
                .Where(value => value.Id == deviceAuthorization.Id)
                .ExecuteDeleteAsync();
            await cleanupContext.AuthorizationCodes
                .Where(value => value.Id == authorizationCode.Id)
                .ExecuteDeleteAsync();
            await cleanupContext.RefreshTokens
                .Where(value => value.Id == refreshToken.Id)
                .ExecuteDeleteAsync();
            await cleanupContext.ClientApiResources
                .Where(value => value.ClientId == client.Id || value.ApiResourceId == resource.Id)
                .ExecuteDeleteAsync();
            await cleanupContext.OAuthClients
                .Where(value => value.Id == client.Id)
                .ExecuteDeleteAsync();
            await cleanupContext.ApiResources
                .Where(value => value.Id == resource.Id)
                .ExecuteDeleteAsync();
        }
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task Deleting_a_legacy_reserved_resource_preserves_all_identity_scopes_and_removes_associations(bool _)
    {
        await using var context = CreateContext();
        await using var transaction = await context.Database.BeginTransactionAsync();

        var suffix = Guid.NewGuid().ToString("N");
        var resource = await CreateLegacyResourceAsync(
            context,
            $"legacy-resource-{suffix}",
            OidcScopes.OpenId);
        var associatedClient = OAuthClient.Create(
            $"legacy-associated-{suffix}",
            "Legacy associated client",
            allowedScopes: OidcScopes.All);
        var unassociatedClient = OAuthClient.Create(
            $"legacy-unassociated-{suffix}",
            "Legacy unassociated client",
            allowedScopes: OidcScopes.All);
        var managedClient = OAuthClient.Create(
            $"legacy-managed-{suffix}",
            "Legacy managed client",
            allowedScopes: OidcScopes.All);
        managedClient.MarkAsSystemManaged();

        context.AddRange(associatedClient, unassociatedClient, managedClient);
        context.Add(ClientApiResource.Create(associatedClient.Id, resource.Id));
        context.Add(ClientApiResource.Create(managedClient.Id, resource.Id));
        await context.SaveChangesAsync();
        context.ChangeTracker.Clear();

        var persistedResource = await context.ApiResources.SingleAsync(value => value.Id == resource.Id);
        await new ApiResourceRepository(new TestUnitOfWork(context)).DeleteAsync(persistedResource);
        context.ChangeTracker.Clear();

        Assert.False(await context.ApiResources.AnyAsync(value => value.Id == resource.Id));
        Assert.False(await context.ClientApiResources.AnyAsync(value => value.ApiResourceId == resource.Id));

        var scopesAfterDelete = await context.OAuthClients
            .AsNoTracking()
            .Where(value => value.Id == associatedClient.Id
                || value.Id == unassociatedClient.Id
                || value.Id == managedClient.Id)
            .ToDictionaryAsync(value => value.Id, value => value.AllowedScopes);
        Assert.Equal(OidcScopes.All, scopesAfterDelete[associatedClient.Id]);
        Assert.Equal(OidcScopes.All, scopesAfterDelete[unassociatedClient.Id]);
        Assert.Equal(OidcScopes.All, scopesAfterDelete[managedClient.Id]);
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData("orders read")]
    [InlineData("订单.read")]
    public async Task Legacy_invalid_audiences_allow_metadata_edits_but_not_new_assignments(string audience)
    {
        await using var context = CreateContext();
        await using var transaction = await context.Database.BeginTransactionAsync();
        var key = $"legacy-{Guid.NewGuid():N}";
        var resource = await CreateLegacyResourceAsync(context, key, $"{key}.{audience}");
        resource.Update(displayName: "Archived resource", audience: resource.Audience, isActive: false);
        var client = OAuthClient.Create(key, "Client");
        context.Add(client);
        await context.SaveChangesAsync();

        var links = new ClientApiResourceRepository(new TestUnitOfWork(context));
        await Assert.ThrowsAsync<ArgumentException>(() => links.AddAsync(ClientApiResource.Create(client.Id, resource.Id)));
        context.ChangeTracker.Clear();
        Assert.False(await context.ClientApiResources.AnyAsync(link => link.ClientId == client.Id));
        Assert.Equal("Archived resource", (await context.ApiResources.SingleAsync(r => r.Id == resource.Id)).DisplayName);
        Assert.DoesNotContain(resource.Audience, (await context.OAuthClients.SingleAsync(c => c.Id == client.Id)).AllowedScopes);
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Removing_all_resource_associations_preserves_identity_scopes(bool legacyReservedAudience)
    {
        await using var context = CreateContext();
        await using var transaction = await context.Database.BeginTransactionAsync();

        var (resource, client) = await SeedAssociatedClientAsync(
            context,
            $"remove-all-{Guid.NewGuid():N}",
            legacyReservedAudience);

        await new ClientApiResourceRepository(new TestUnitOfWork(context))
            .RemoveByApiResourceIdAsync(resource.Id);
        context.ChangeTracker.Clear();

        Assert.True(await context.ApiResources.AnyAsync(value => value.Id == resource.Id));
        Assert.False(await context.ClientApiResources.AnyAsync(value => value.ApiResourceId == resource.Id));
        var storedClient = await context.OAuthClients
            .AsNoTracking()
            .SingleAsync(value => value.Id == client.Id);
        Assert.Equal(OidcScopes.All, storedClient.AllowedScopes);
        var cutoffAfterRemoval = Assert.IsType<DateTimeOffset>(storedClient.AccessTokensInvalidBefore);

        await new ClientApiResourceRepository(new TestUnitOfWork(context))
            .AddAsync(ClientApiResource.Create(client.Id, resource.Id));
        context.ChangeTracker.Clear();
        var restoredClient = await context.OAuthClients
            .AsNoTracking()
            .SingleAsync(value => value.Id == client.Id);
        Assert.NotNull(restoredClient.AccessTokensInvalidBefore);
        Assert.True(restoredClient.AccessTokensInvalidBefore > cutoffAfterRemoval);
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Revoking_one_resource_association_preserves_identity_scopes(bool legacyReservedAudience)
    {
        await using var context = CreateContext();
        await using var transaction = await context.Database.BeginTransactionAsync();

        var (resource, client) = await SeedAssociatedClientAsync(
            context,
            $"remove-one-{Guid.NewGuid():N}",
            legacyReservedAudience);

        await new ClientApiResourceRepository(new TestUnitOfWork(context))
            .RemoveAsync(client.Id, resource.Id);
        context.ChangeTracker.Clear();

        Assert.True(await context.ApiResources.AnyAsync(value => value.Id == resource.Id));
        Assert.False(await context.ClientApiResources.AnyAsync(value => value.ApiResourceId == resource.Id));
        var storedClient = await context.OAuthClients
            .AsNoTracking()
            .SingleAsync(value => value.Id == client.Id);
        Assert.Equal(OidcScopes.All, storedClient.AllowedScopes);
        Assert.NotNull(storedClient.AccessTokensInvalidBefore);
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task A_stale_client_snapshot_cannot_restore_audience_after_resource_deletion(bool _)
    {
        var suffix = Guid.NewGuid().ToString("N");
        var audience = $"stale-{suffix}.api";
        var resource = ApiResource.Create($"stale-resource-{suffix}", "Stale resource", audience);
        var client = OAuthClient.Create(
            $"stale-client-{suffix}",
            "Stale client",
            allowedScopes: [audience]);

        await using (var setupContext = CreateContext())
        {
            setupContext.AddRange(resource, client);
            setupContext.Add(ClientApiResource.Create(client.Id, resource.Id));
            await setupContext.SaveChangesAsync();
        }

        try
        {
            await using var staleContext = CreateContext();
            var staleClient = await staleContext.OAuthClients
                .SingleAsync(value => value.Id == client.Id);

            await using (var deleteContext = CreateContext())
            {
                var resourceToDelete = await deleteContext.ApiResources
                    .SingleAsync(value => value.Id == resource.Id);
                await new ApiResourceRepository(new TestUnitOfWork(deleteContext))
                    .DeleteAsync(resourceToDelete);
            }

            staleClient.Update(clientName: "stale overwrite");
            await Assert.ThrowsAsync<DbUpdateConcurrencyException>(() =>
                new OAuthClientRepository(new TestUnitOfWork(staleContext)).UpdateAsync(staleClient));

            await using var readContext = CreateContext();
            var storedClient = await readContext.OAuthClients
                .AsNoTracking()
                .SingleAsync(value => value.Id == client.Id);
            Assert.DoesNotContain(audience, storedClient.AllowedScopes);
            Assert.False(await readContext.ApiResources.AnyAsync(value => value.Id == resource.Id));
        }
        finally
        {
            await using var cleanupContext = CreateContext();
            await cleanupContext.ClientApiResources
                .Where(value => value.ClientId == client.Id || value.ApiResourceId == resource.Id)
                .ExecuteDeleteAsync();
            await cleanupContext.ApiResources
                .Where(value => value.Id == resource.Id)
                .ExecuteDeleteAsync();
            await cleanupContext.OAuthClients
                .Where(value => value.Id == client.Id)
                .ExecuteDeleteAsync();
        }
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task Deleting_a_client_cleans_associations_secrets_and_token_rows(bool _)
    {
        await using var context = CreateContext();
        await using var transaction = await context.Database.BeginTransactionAsync();

        var suffix = Guid.NewGuid().ToString("N");
        var client = OAuthClient.Create($"deleted-client-{suffix}", "Deleted client");
        var resource = ApiResource.Create($"client-resource-{suffix}", "Client resource", $"client-{suffix}.api");
        var secret = OAuthClientSecret.CreateSharedSecret(client.Id, $"secret-{suffix}");
        var user = User.Create($"consent-user-{suffix}", "Test-password-only-123!", "Consent user");
        var userId = user.Id;
        var authorizationCode = AuthorizationCode.Create(
            client.ClientId,
            userId,
            "https://client.example.test/callback",
            OidcScopes.OpenId).Entity;
        var refreshToken = RefreshToken.Create(client.ClientId, userId, OidcScopes.OpenId).Entity;
        var pendingDevice = DeviceAuthorization.Create(client.ClientId, OidcScopes.OpenId).Entity;
        var approvedDevice = DeviceAuthorization.Create(client.ClientId, OidcScopes.OpenId).Entity;
        approvedDevice.Approve(userId);
        var consent = ConsentGrant.Create(userId, client.ClientId, OidcScopes.OpenId, claims: null);

        context.AddRange(user, client, resource, secret, authorizationCode, refreshToken, pendingDevice, approvedDevice, consent);
        context.Add(ClientApiResource.Create(client.Id, resource.Id));
        await context.SaveChangesAsync();
        context.ChangeTracker.Clear();

        var repository = new OAuthClientRepository(new TestUnitOfWork(context));
        var persistedClient = await repository.GetByIdAsync(client.Id);
        Assert.NotNull(persistedClient);
        await repository.DeleteAsync(persistedClient!);
        context.ChangeTracker.Clear();

        Assert.False(await context.OAuthClients.AnyAsync(value => value.Id == client.Id));
        Assert.False(await context.OAuthClientSecrets.AnyAsync(value => value.ClientId == client.Id));
        Assert.False(await context.ClientApiResources.AnyAsync(value => value.ClientId == client.Id));
        Assert.False(await context.AuthorizationCodes.AnyAsync(value => value.ClientId == client.ClientId));
        Assert.False(await context.RefreshTokens.AnyAsync(value => value.ClientId == client.ClientId));
        Assert.False(await context.Set<ConsentGrant>().AnyAsync(value => value.ClientId == client.ClientId));

        var deviceStates = await context.DeviceAuthorizations
            .AsNoTracking()
            .Where(value => value.ClientId == client.ClientId)
            .Select(value => value.Status)
            .ToListAsync();
        Assert.Equal(
            [DeviceAuthorizationStatus.Denied, DeviceAuthorizationStatus.Denied],
            deviceStates.OrderBy(value => value).ToArray());
        Assert.True(await context.ApiResources.AnyAsync(value => value.Id == resource.Id));
    }

    private static AuthDbContext CreateContext(DbCommandInterceptor? interceptor = null)
    {
        var connection = Environment.GetEnvironmentVariable(PostgreSqlTimestampTests.ConnectionVariable)
            ?? throw new InvalidOperationException(
                $"Set {PostgreSqlTimestampTests.ConnectionVariable} to an isolated test database.");
        var settings = new NpgsqlConnectionStringBuilder(connection);
        if (settings.Host is not "localhost" and not "127.0.0.1"
            || settings.Database?.EndsWith("_utc_regression", StringComparison.Ordinal) != true)
        {
            throw new InvalidOperationException(
                "Resource lifecycle regressions require a local database ending in _utc_regression.");
        }

        var options = new DbContextOptionsBuilder<AuthDbContext>()
            .UseNpgsql(connection);
        if (interceptor is not null)
            options.AddInterceptors(interceptor);

        return new AuthDbContext(options.Options);
    }

    private static async Task<ApiResource> CreateLegacyResourceAsync(
        AuthDbContext context,
        string name,
        string reservedAudience)
    {
        var resource = ApiResource.Create(name, "Legacy resource", $"legacy-{Guid.NewGuid():N}.api");
        context.Add(resource);
        await context.SaveChangesAsync();

        await context.Database.ExecuteSqlInterpolatedAsync($"""
            UPDATE nexusauth.api_resources
            SET audience = {reservedAudience}
            WHERE id = {resource.Id};
            """);
        context.ChangeTracker.Clear();
        return await context.ApiResources.SingleAsync(value => value.Id == resource.Id);
    }

    private static async Task<(ApiResource Resource, OAuthClient Client)> SeedAssociatedClientAsync(
        AuthDbContext context,
        string name,
        bool legacyReservedAudience)
    {
        var resource = legacyReservedAudience
            ? await CreateLegacyResourceAsync(context, $"{name}-resource", OidcScopes.OpenId)
            : ApiResource.Create($"{name}-resource", "Resource", $"{name}.api");
        if (!legacyReservedAudience)
            context.Add(resource);

        var allowedScopes = OidcScopes.All
            .Append(resource.Audience)
            .Distinct(StringComparer.Ordinal)
            .ToArray();
        var client = OAuthClient.Create(
            $"{name}-client",
            "Resource client",
            allowedScopes: allowedScopes);
        client.MarkAsSystemManaged();

        context.Add(client);
        context.Add(ClientApiResource.Create(client.Id, resource.Id));
        await context.SaveChangesAsync();
        context.ChangeTracker.Clear();
        return (resource, client);
    }

    private sealed class TestUnitOfWork(AuthDbContext context) : IUnitOfWork
    {
        public ILuckDbContext GetLuckDbContext() => context;

        public Task<int> CommitAsync(CancellationToken ct = default) => context.SaveChangesAsync(ct);
    }

    private sealed class ResourceDeleteFailureInterceptor : DbCommandInterceptor
    {
        public override InterceptionResult<DbDataReader> ReaderExecuting(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result)
        {
            if (ShouldFail(command))
                throw new InvalidOperationException("forced resource delete failure");

            return base.ReaderExecuting(command, eventData, result);
        }

        public override ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default)
        {
            if (ShouldFail(command))
                throw new InvalidOperationException("forced resource delete failure");

            return base.ReaderExecutingAsync(command, eventData, result, cancellationToken);
        }

        public override InterceptionResult<int> NonQueryExecuting(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<int> result)
        {
            if (ShouldFail(command))
                throw new InvalidOperationException("forced resource delete failure");

            return base.NonQueryExecuting(command, eventData, result);
        }

        public override ValueTask<InterceptionResult<int>> NonQueryExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default)
        {
            if (ShouldFail(command))
                throw new InvalidOperationException("forced resource delete failure");

            return base.NonQueryExecutingAsync(command, eventData, result, cancellationToken);
        }

        private static bool ShouldFail(DbCommand command)
        {
            return command.CommandText.Contains("DELETE FROM", StringComparison.OrdinalIgnoreCase)
                && command.CommandText.Contains("nexusauth.api_resources", StringComparison.OrdinalIgnoreCase);
        }
    }
}
