using System.Data.Common;
using Luck.Framework.UnitOfWorks;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using NexusAuth.Application.Clients;
using NexusAuth.Domain.AggregateRoots.ApiResources;
using NexusAuth.Domain.AggregateRoots.OAuthClients;
using NexusAuth.Domain.Entities;
using NexusAuth.Persistence.Repositories;
using NexusAuth.Shared.OAuth;
using Npgsql;
using Xunit;
using AuthDbContext = NexusAuth.Persistence.DbContext;

namespace NexusAuth.Host.IntegrationTests;

/// <summary>
/// Verifies that workbench client mutations are atomic across client, secret,
/// refresh-token and client/API-resource rows in PostgreSQL.
/// </summary>
public sealed class ClientMutationAtomicityPostgreSqlTests
{
    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task Create_rolls_back_client_secret_and_association_when_association_insert_fails(bool _)
    {
        var suffix = Guid.NewGuid().ToString("N");
        var resource = ApiResource.Create($"create-atomic-{suffix}", "Atomic resource", $"create-atomic-{suffix}.api");

        await using (var setupContext = CreateContext())
        {
            setupContext.Add(resource);
            await setupContext.SaveChangesAsync();
        }

        var request = new CreateClientRequest(
            ClientId: $"create-atomic-{suffix}",
            ClientName: "Create atomic client",
            Description: null,
            RedirectUris: null,
            PostLogoutRedirectUris: null,
            AllowedScopes: [OidcScopes.OpenId],
            AllowedGrantTypes: [OAuthGrantTypes.ClientCredentials],
            RequirePkce: false,
            TokenEndpointAuthMethod: OAuthClientAuthenticationMethods.ClientSecretPost,
            AutoGenerateJwks: false,
            Jwks: null,
            JwksUri: null,
            ApiResourceIds: [resource.Id]);

        try
        {
            Guid? failedClientId;
            var interceptor = new AssociationCommandFailureInterceptor("INSERT INTO", resource.Id);
            await using (var failedContext = CreateContext(interceptor))
            {
                using var serviceProvider = new ServiceCollection().BuildServiceProvider();
                var service = CreateService(failedContext, serviceProvider);

                var failure = await Assert.ThrowsAsync<DbUpdateException>(() => service.CreateAsync(request));
                Assert.IsType<InvalidOperationException>(failure.InnerException);
                failedClientId = interceptor.ClientId;
            }

            Assert.NotNull(failedClientId);
            await using (var verificationContext = CreateContext())
            {
                Assert.False(await verificationContext.OAuthClients
                    .AnyAsync(client => client.Id == failedClientId.Value || client.ClientId == request.ClientId));
                Assert.False(await verificationContext.OAuthClientSecrets
                    .AnyAsync(secret => secret.ClientId == failedClientId.Value));
                Assert.False(await verificationContext.ClientApiResources
                    .AnyAsync(association => association.ClientId == failedClientId.Value
                        || association.ApiResourceId == resource.Id));
            }

            await using (var retryContext = CreateContext())
            {
                using var serviceProvider = new ServiceCollection().BuildServiceProvider();
                var service = CreateService(retryContext, serviceProvider);

                var retried = await service.CreateAsync(request);

                Assert.Equal(request.ClientId, retried.Client.ClientId);
                Assert.Contains(resource.Id, retried.Client.ApiResourceIds);
            }

            await using var storedContext = CreateContext();
            var storedClient = await storedContext.OAuthClients
                .AsNoTracking()
                .SingleAsync(client => client.ClientId == request.ClientId);
            Assert.True(await storedContext.OAuthClientSecrets.AnyAsync(secret => secret.ClientId == storedClient.Id));
            Assert.True(await storedContext.ClientApiResources.AnyAsync(association =>
                association.ClientId == storedClient.Id && association.ApiResourceId == resource.Id));
        }
        finally
        {
            await using var cleanupContext = CreateContext();
            var clientIds = await cleanupContext.OAuthClients
                .Where(client => client.ClientId == request.ClientId)
                .Select(client => client.Id)
                .ToListAsync();
            await cleanupContext.ClientApiResources
                .Where(association => clientIds.Contains(association.ClientId)
                    || association.ApiResourceId == resource.Id)
                .ExecuteDeleteAsync();
            await cleanupContext.OAuthClientSecrets
                .Where(secret => clientIds.Contains(secret.ClientId))
                .ExecuteDeleteAsync();
            await cleanupContext.OAuthClients
                .Where(client => clientIds.Contains(client.Id))
                .ExecuteDeleteAsync();
            await cleanupContext.ApiResources
                .Where(apiResource => apiResource.Id == resource.Id)
                .ExecuteDeleteAsync();
        }
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task Update_rolls_back_client_and_associations_when_a_later_association_delete_fails(bool _)
    {
        var suffix = Guid.NewGuid().ToString("N");
        var oldAudience = $"update-old-{suffix}.api";
        var oldName = $"Original client {suffix}";
        var updatedName = $"Updated client {suffix}";
        var oldResource = ApiResource.Create($"update-old-{suffix}", "Old resource", oldAudience);
        var newResource = ApiResource.Create($"update-new-{suffix}", "New resource", $"update-new-{suffix}.api");
        var client = OAuthClient.Create(
            $"update-atomic-{suffix}",
            oldName,
            allowedScopes: [OidcScopes.OpenId, oldAudience],
            allowedGrantTypes: [OAuthGrantTypes.ClientCredentials],
            requirePkce: false,
            tokenEndpointAuthMethod: OAuthClientAuthenticationMethods.ClientSecretPost);

        await using (var setupContext = CreateContext())
        {
            setupContext.AddRange(client, oldResource, newResource);
            setupContext.Add(ClientApiResource.Create(client.Id, oldResource.Id));
            await setupContext.SaveChangesAsync();
        }

        try
        {
            var interceptor = new AssociationCommandFailureInterceptor("DELETE FROM", oldResource.Id);
            await using (var failedContext = CreateContext(interceptor))
            {
                using var serviceProvider = new ServiceCollection().BuildServiceProvider();
                var service = CreateService(failedContext, serviceProvider);
                var request = new UpdateClientRequest(
                    ClientName: updatedName,
                    Description: null,
                    RedirectUris: null,
                    PostLogoutRedirectUris: null,
                    AllowedScopes: null,
                    AllowedGrantTypes: null,
                    RequirePkce: null,
                    TokenEndpointAuthMethod: null,
                    Jwks: null,
                    JwksUri: null,
                    IsActive: null,
                    ApiResourceIds: [newResource.Id]);

                var failure = await Assert.ThrowsAsync<DbUpdateException>(() => service.UpdateAsync(client.Id, request));
                Assert.IsType<InvalidOperationException>(failure.InnerException);
            }

            await using var verificationContext = CreateContext();
            var storedClient = await verificationContext.OAuthClients
                .AsNoTracking()
                .SingleAsync(value => value.Id == client.Id);
            Assert.Equal(oldName, storedClient.ClientName);
            Assert.Equal([OidcScopes.OpenId, oldAudience], storedClient.AllowedScopes);
            Assert.True(await verificationContext.ClientApiResources.AnyAsync(association =>
                association.ClientId == client.Id && association.ApiResourceId == oldResource.Id));
            Assert.False(await verificationContext.ClientApiResources.AnyAsync(association =>
                association.ClientId == client.Id && association.ApiResourceId == newResource.Id));
        }
        finally
        {
            await using var cleanupContext = CreateContext();
            await cleanupContext.ClientApiResources
                .Where(association => association.ClientId == client.Id
                    || association.ApiResourceId == oldResource.Id
                    || association.ApiResourceId == newResource.Id)
                .ExecuteDeleteAsync();
            await cleanupContext.OAuthClients
                .Where(value => value.Id == client.Id)
                .ExecuteDeleteAsync();
            await cleanupContext.ApiResources
                .Where(resource => resource.Id == oldResource.Id || resource.Id == newResource.Id)
                .ExecuteDeleteAsync();
        }
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true, true)]
    [InlineData(true, false)]
    [InlineData(false, false)]
    public async Task Credential_mutations_roll_back_on_save_or_mapping_failure_and_can_be_retried(
        bool reset, bool failSecondSave)
    {
        var client = OAuthClient.Create($"credential-{Guid.NewGuid():N}", "Credential test",
            tokenEndpointAuthMethod: OAuthClientAuthenticationMethods.ClientSecretPost);
        var original = OAuthClientSecret.CreateSharedSecret(client.Id, Guid.NewGuid().ToString("N"));
        var refresh = RefreshToken.Create(client.ClientId, Guid.NewGuid(), OidcScopes.OpenId).Entity;
        using var provider = new ServiceCollection().BuildServiceProvider();
        Task<ClientMutationResultDto> Mutate(ClientService service) => reset
            ? service.ResetCredentialAsync(client.Id, new GenerateClientCredentialRequest())
            : service.GenerateCredentialAsync(client.Id, new GenerateClientCredentialRequest());

        await using var db = CreateContext();
        db.AddRange(client, original, refresh);
        await db.SaveChangesAsync();
        db.ChangeTracker.Clear();
        try
        {
            var interceptor = failSecondSave ? null : new AssociationCommandFailureInterceptor("SELECT", Guid.Empty);
            await using (var failed = CreateContext(interceptor))
            {
                using var changes = new NexusAuth.Persistence.AdministrativeChanges(failed);
                var saves = 0;
                failed.SavingChanges += (_, _) =>
                {
                    if (++saves == 2 && failSecondSave)
                        throw new InvalidOperationException("Second save failed intentionally.");
                };
                var error = await Assert.ThrowsAsync<InvalidOperationException>(() => Mutate(CreateService(failed, provider)));
                Assert.Contains(failSecondSave ? "Second save" : "SELECT", error.Message);
                Assert.Empty(changes.CommittedSummary);
            }

            var stored = await db.OAuthClientSecrets.AsNoTracking().SingleAsync(s => s.ClientId == client.Id);
            Assert.Equal(original.Id, stored.Id);
            Assert.True(stored.IsActive);
            Assert.Null((await db.OAuthClients.AsNoTracking().SingleAsync(c => c.Id == client.Id)).AccessTokensInvalidBefore);
            Assert.False((await db.RefreshTokens.AsNoTracking().SingleAsync(t => t.Id == refresh.Id)).IsRevoked);

            await using var retry = CreateContext();
            var result = await Mutate(CreateService(retry, provider));
            var secrets = await db.OAuthClientSecrets.Where(s => s.ClientId == client.Id).ToListAsync();
            Assert.Equal(2, secrets.Count);
            Assert.Equal(!reset, secrets.Single(s => s.Id == original.Id).IsActive);
            Assert.True(secrets.Single(s => s.Id != original.Id).VerifySharedSecret(result.GeneratedCredential!.ClientSecret!));
            Assert.Equal(reset, (await db.OAuthClients.SingleAsync(c => c.Id == client.Id)).AccessTokensInvalidBefore.HasValue);
            Assert.Equal(reset, (await db.RefreshTokens.SingleAsync(t => t.Id == refresh.Id)).IsRevoked);
        }
        finally
        {
            await db.OAuthClients.Where(c => c.Id == client.Id).ExecuteDeleteAsync();
        }
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task Assigned_resources_are_searchable_by_key_once_and_each_audience_is_usable_as_a_scope(bool _)
    {
        await using var context = CreateContext();
        await using var transaction = await context.Database.BeginTransactionAsync();
        var key = $"key-{Guid.NewGuid():N}";
        var first = ApiResource.Create($"{key}-a", "First", $"{key}.read");
        var second = ApiResource.Create($"{key}-b", "Second", $"https://example.test/{key}");
        context.AddRange(first, second);
        await context.SaveChangesAsync();
        using var provider = new ServiceCollection().BuildServiceProvider();
        var service = CreateService(context, provider);
        var created = await service.CreateAsync(new CreateClientRequest(
            $"search-{Guid.NewGuid():N}", "Searchable client", null, null, null, null,
            [OAuthGrantTypes.ClientCredentials], false, OAuthClientAuthenticationMethods.ClientSecretPost,
            false, null, null, [first.Id, second.Id]));

        var page = await service.GetPagedAsync(key, isActive: true, pageSize: 1);
        Assert.Equal(1, page.Total);
        Assert.Equal(created.Client.Id, Assert.Single(page.Items).Id);
        Assert.Empty((await service.GetPagedAsync(key, page: 2, pageSize: 1)).Items);
        Assert.Empty(await service.GetAllAsync(key, isActive: false));
        Assert.Equal(created.Client.Id, Assert.Single(await service.GetAllAsync(key)).Id);
        foreach (var resource in new[] { first, second })
        {
            var validation = await service.ValidateScopesAsync(created.Client.ClientId, resource.Audience, false);
            Assert.True(validation.IsSuccess);
            Assert.Equal(resource.Audience, validation.NormalizedScope);
        }
    }

    private static ClientService CreateService(AuthDbContext context, ServiceProvider serviceProvider)
    {
        var unitOfWork = new TestUnitOfWork(context);
        return new ClientService(
            new OAuthClientRepository(unitOfWork),
            new ApiResourceRepository(unitOfWork),
            new OAuthClientSecretRepository(unitOfWork),
            new ClientApiResourceRepository(unitOfWork),
            new RefreshTokenRepository(unitOfWork),
            serviceProvider,
            NullLogger<ClientService>.Instance);
    }

    private static AuthDbContext CreateContext(AssociationCommandFailureInterceptor? interceptor = null)
    {
        var connectionString = Environment.GetEnvironmentVariable(PostgreSqlTimestampTests.ConnectionVariable)
            ?? throw new InvalidOperationException(
                $"Set {PostgreSqlTimestampTests.ConnectionVariable} to an isolated test database.");
        var settings = new NpgsqlConnectionStringBuilder(connectionString);
        if (settings.Host is not "localhost" and not "127.0.0.1"
            || settings.Database?.EndsWith("_utc_regression", StringComparison.Ordinal) != true)
        {
            throw new InvalidOperationException(
                "Client mutation regressions require a local database ending in _utc_regression.");
        }

        var options = new DbContextOptionsBuilder<AuthDbContext>()
            .UseNpgsql(connectionString);
        if (interceptor is not null)
            options.AddInterceptors(interceptor);

        return new AuthDbContext(options.Options);
    }

    private sealed class AssociationCommandFailureInterceptor(string commandVerb, Guid excludedResourceId)
        : DbCommandInterceptor
    {
        public Guid? ClientId { get; private set; }

        public override InterceptionResult<DbDataReader> ReaderExecuting(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result)
        {
            if (ShouldFail(command))
                throw CaptureFailure(command);

            return base.ReaderExecuting(command, eventData, result);
        }

        public override ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default)
        {
            if (ShouldFail(command))
                throw CaptureFailure(command);

            return base.ReaderExecutingAsync(command, eventData, result, cancellationToken);
        }

        public override InterceptionResult<int> NonQueryExecuting(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<int> result)
        {
            if (ShouldFail(command))
                throw CaptureFailure(command);

            return base.NonQueryExecuting(command, eventData, result);
        }

        public override ValueTask<InterceptionResult<int>> NonQueryExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default)
        {
            if (ShouldFail(command))
                throw CaptureFailure(command);

            return base.NonQueryExecutingAsync(command, eventData, result, cancellationToken);
        }

        private bool ShouldFail(DbCommand command)
        {
            return command.CommandText.Contains("nexusauth.client_api_resources", StringComparison.Ordinal)
                && command.CommandText.Contains(commandVerb, StringComparison.OrdinalIgnoreCase);
        }

        private InvalidOperationException CaptureFailure(DbCommand command)
        {
            ClientId = command.Parameters
                .Cast<DbParameter>()
                .Select(parameter => parameter.Value)
                .OfType<Guid>()
                .Where(value => value != excludedResourceId)
                .Cast<Guid?>()
                .FirstOrDefault();

            return new InvalidOperationException(
                $"Association command containing '{commandVerb}' failed intentionally after earlier writes.");
        }
    }

    private sealed class TestUnitOfWork(AuthDbContext context) : IUnitOfWork
    {
        public ILuckDbContext GetLuckDbContext() => context;

        public Task<int> CommitAsync(CancellationToken ct = default) => context.SaveChangesAsync(ct);
    }
}
