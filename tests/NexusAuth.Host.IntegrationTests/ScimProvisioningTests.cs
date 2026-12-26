using System.Collections.Concurrent;
using Microsoft.Extensions.Logging;
using NexusAuth.Host.Filters;
using System.Linq.Expressions;
using System.Net;
using System.Net.Http.Headers;
using System.Reflection;
using System.Text;
using System.Text.Json;
using Luck.DDD.Domain.Repositories;
using Luck.Framework.UnitOfWorks;
using Microsoft.EntityFrameworkCore;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using NexusAuth.Application.Services.Scim;
using NexusAuth.Application.Services.Sessions;
using NexusAuth.Domain.AggregateRoots.Users;
using NexusAuth.Domain.Entities;
using NexusAuth.Domain.Repositories;
using NexusAuth.Persistence.Repositories;
using Npgsql;
using Xunit;

namespace NexusAuth.Host.IntegrationTests;

public sealed class ScimProvisioningTests : IClassFixture<ScimProvisioningFactory>
{
    private const string ReadWriteToken = "integration-read-write-token";
    private const string ReadOnlyToken = "integration-read-only-token";
    private const string SecondReadWriteToken = TestScimCredentialService.SecondReadWriteToken;
    private readonly ScimProvisioningFactory factory;

    public ScimProvisioningTests(ScimProvisioningFactory factory)
    {
        this.factory = factory;
        factory.Users.Reset();
        factory.Audit.Messages.Clear();
    }

    [Fact]
    public async Task Service_provider_config_requires_a_valid_read_credential()
    {
        using var client = factory.CreateClient();

        var unauthorized = await client.GetAsync("/scim/v2/ServiceProviderConfig");
        Assert.Equal(HttpStatusCode.Unauthorized, unauthorized.StatusCode);
        await AssertScimResponseAsync(unauthorized, "urn:ietf:params:scim:api:messages:2.0:Error");

        UseBearer(client, ReadWriteToken);
        var response = await client.GetAsync("/scim/v2/ServiceProviderConfig");

        response.EnsureSuccessStatusCode();
        using var document = await AssertScimResponseAsync(response, "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig");
        Assert.True(document.RootElement.GetProperty("patch").GetProperty("supported").GetBoolean());
        Assert.True(document.RootElement.GetProperty("filter").GetProperty("supported").GetBoolean());
    }

    [Fact]
    public async Task Read_only_credential_is_rejected_before_the_request_body_is_bound()
    {
        using var client = factory.CreateClient();
        UseBearer(client, ReadOnlyToken);
        using var request = ScimRequest(HttpMethod.Post, "/scim/v2/Users", "{");

        var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        using var document = await AssertScimResponseAsync(response, "urn:ietf:params:scim:api:messages:2.0:Error");
        Assert.Equal("forbidden", document.RootElement.GetProperty("scimType").GetString());
        Assert.Empty(factory.Users.Users);
        var audit = Assert.Single(factory.Audit.Messages);
        Assert.Contains(TestScimCredentialService.ReadOnlyCredentialId.ToString(), audit);
        Assert.Contains("403", audit);
        Assert.DoesNotContain(ReadOnlyToken, audit);
    }

    [Fact]
    public async Task User_can_be_created_filtered_replaced_patched_and_deleted()
    {
        using var client = factory.CreateClient();
        UseBearer(client, ReadWriteToken);

        var createResponse = await PostUserAsync(client, "alice", "idp-alice", "alice@example.com");
        Assert.Equal(HttpStatusCode.Created, createResponse.StatusCode);
        using var created = await AssertScimResponseAsync(createResponse, "urn:ietf:params:scim:schemas:core:2.0:User");
        var userId = created.RootElement.GetProperty("id").GetGuid();
        var audit = Assert.Single(factory.Audit.Messages);
        Assert.Contains(TestScimCredentialService.ReadWriteCredentialId.ToString(), audit);
        Assert.Contains(userId.ToString(), audit);
        Assert.Contains("201", audit);
        Assert.DoesNotContain("alice", audit);
        Assert.DoesNotContain(ReadWriteToken, audit);
        var createEtag = Assert.Single(createResponse.Headers.ETag is null ? [] : new[] { createResponse.Headers.ETag.Tag });
        Assert.Equal("idp-alice", created.RootElement.GetProperty("externalId").GetString());

        var filteredResponse = await client.GetAsync("/scim/v2/Users?filter=externalId%20eq%20%22idp-alice%22");
        filteredResponse.EnsureSuccessStatusCode();
        using (var filtered = await AssertScimResponseAsync(filteredResponse, "urn:ietf:params:scim:api:messages:2.0:ListResponse"))
        {
            Assert.Equal(1, filtered.RootElement.GetProperty("totalResults").GetInt32());
            Assert.Equal(userId, filtered.RootElement.GetProperty("resources")[0].GetProperty("id").GetGuid());
        }

        var disableResponse = await PatchAsync(client, userId, createEtag,
            """{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false}]}""");
        disableResponse.EnsureSuccessStatusCode();
        using var disabled = await AssertScimResponseAsync(disableResponse, "urn:ietf:params:scim:schemas:core:2.0:User");
        Assert.False(disabled.RootElement.GetProperty("active").GetBoolean());

        var enableEtag = disableResponse.Headers.ETag!.Tag;
        var objectPatchResponse = await PatchAsync(client, userId, enableEtag,
            """{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","value":{"active":true,"title":"Engineer","name":{"givenName":"Alicia"}}}]}""");
        objectPatchResponse.EnsureSuccessStatusCode();
        using var patched = await AssertScimResponseAsync(objectPatchResponse, "urn:ietf:params:scim:schemas:core:2.0:User");
        Assert.True(patched.RootElement.GetProperty("active").GetBoolean());
        Assert.Equal("Engineer", patched.RootElement.GetProperty("title").GetString());
        Assert.Equal("Alicia", patched.RootElement.GetProperty("name").GetProperty("givenName").GetString());

        var replaceRequest = """{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"alice.renamed","externalId":"idp-alice","active":true,"name":{"givenName":"Alice","familyName":"Renamed"},"emails":[{"value":"alice.renamed@example.com","primary":true}]}""";
        using var replaceMessage = ScimRequest(HttpMethod.Put, $"/scim/v2/Users/{userId}", replaceRequest, objectPatchResponse.Headers.ETag!.Tag);
        var replaceResponse = await client.SendAsync(replaceMessage);
        replaceResponse.EnsureSuccessStatusCode();
        using var replaced = await AssertScimResponseAsync(replaceResponse, "urn:ietf:params:scim:schemas:core:2.0:User");
        Assert.Equal("alice.renamed", replaced.RootElement.GetProperty("userName").GetString());
        Assert.Equal("alice.renamed@example.com", replaced.RootElement.GetProperty("emails")[0].GetProperty("value").GetString());

        using var deleteMessage = ScimRequest(HttpMethod.Delete, $"/scim/v2/Users/{userId}", null, replaceResponse.Headers.ETag!.Tag);
        var deleteResponse = await client.SendAsync(deleteMessage);
        Assert.Equal(HttpStatusCode.NoContent, deleteResponse.StatusCode);

        var missingResponse = await client.GetAsync($"/scim/v2/Users/{userId}");
        Assert.Equal(HttpStatusCode.NotFound, missingResponse.StatusCode);
        Assert.Empty(factory.Users.Users);
    }

    [Fact]
    public async Task Duplicate_external_id_returns_a_scim_uniqueness_error()
    {
        using var client = factory.CreateClient();
        UseBearer(client, ReadWriteToken);
        (await PostUserAsync(client, "first", "shared-external")).EnsureSuccessStatusCode();

        var duplicate = await PostUserAsync(client, "second", "shared-external");

        Assert.Equal(HttpStatusCode.Conflict, duplicate.StatusCode);
        using var document = await AssertScimResponseAsync(duplicate, "urn:ietf:params:scim:api:messages:2.0:Error");
        Assert.Equal("uniqueness", document.RootElement.GetProperty("scimType").GetString());
        Assert.Single(factory.Users.Users);
    }

    [Fact]
    public async Task Scim_credentials_only_see_and_modify_users_they_provisioned()
    {
        using var firstClient = factory.CreateClient();
        UseBearer(firstClient, ReadWriteToken);
        using var secondClient = factory.CreateClient();
        UseBearer(secondClient, SecondReadWriteToken);
        var local = User.Create("local.user", "password-for-fixture", "Local User", "local@example.test");
        await factory.Users.AddAsync(local);

        var firstResponse = await PostUserAsync(firstClient, "first.user", "shared-external", "first@example.test");
        Assert.Equal(HttpStatusCode.Created, firstResponse.StatusCode);
        using var firstDocument = await AssertScimResponseAsync(firstResponse, "urn:ietf:params:scim:schemas:core:2.0:User");
        var firstId = firstDocument.RootElement.GetProperty("id").GetGuid();
        var firstEtag = firstResponse.Headers.ETag!.Tag;

        var secondResponse = await PostUserAsync(secondClient, "second.user", "shared-external", "second@example.test");
        Assert.Equal(HttpStatusCode.Created, secondResponse.StatusCode);
        using var secondDocument = await AssertScimResponseAsync(secondResponse, "urn:ietf:params:scim:schemas:core:2.0:User");
        var secondId = secondDocument.RootElement.GetProperty("id").GetGuid();

        var duplicate = await PostUserAsync(secondClient, "duplicate.user", "shared-external", "duplicate@example.test");
        Assert.Equal(HttpStatusCode.Conflict, duplicate.StatusCode);
        using (var duplicateDocument = await AssertScimResponseAsync(duplicate, "urn:ietf:params:scim:api:messages:2.0:Error"))
            Assert.Equal("uniqueness", duplicateDocument.RootElement.GetProperty("scimType").GetString());

        using (var list = await AssertScimResponseAsync(
                   await firstClient.GetAsync("/scim/v2/Users"),
                   "urn:ietf:params:scim:api:messages:2.0:ListResponse"))
        {
            Assert.Equal(1, list.RootElement.GetProperty("totalResults").GetInt32());
            Assert.Equal(firstId, list.RootElement.GetProperty("resources")[0].GetProperty("id").GetGuid());
        }

        using (var filtered = await AssertScimResponseAsync(
                   await firstClient.GetAsync("/scim/v2/Users?filter=externalId%20eq%20%22shared-external%22"),
                   "urn:ietf:params:scim:api:messages:2.0:ListResponse"))
            Assert.Equal(firstId, filtered.RootElement.GetProperty("resources")[0].GetProperty("id").GetGuid());

        Assert.Equal(HttpStatusCode.NotFound, (await firstClient.GetAsync($"/scim/v2/Users/{secondId}")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await firstClient.GetAsync($"/scim/v2/Users/{local.Id}")).StatusCode);

        var crossScopePatch = await PatchAsync(firstClient, secondId, "\"1\"",
            """{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"title","value":"Taken over"}]}""");
        Assert.Equal(HttpStatusCode.NotFound, crossScopePatch.StatusCode);
        Assert.Null(factory.Users.Users.Single(user => user.Id == secondId).Title);

        using (var crossScopeDelete = ScimRequest(HttpMethod.Delete, $"/scim/v2/Users/{secondId}", null))
        {
            crossScopeDelete.Headers.TryAddWithoutValidation("If-Match", "\"1\"");
            Assert.Equal(HttpStatusCode.NotFound, (await firstClient.SendAsync(crossScopeDelete)).StatusCode);
        }
        Assert.Contains(factory.Users.Users, user => user.Id == secondId);

        var first = factory.Users.Users.Single(user => user.Id == firstId);
        var second = factory.Users.Users.Single(user => user.Id == secondId);
        Assert.Equal(TestScimCredentialService.ReadWriteCredentialId, first.ProvisionedByCredentialId);
        Assert.Equal(TestScimCredentialService.SecondReadWriteCredentialId, second.ProvisionedByCredentialId);
        Assert.Null(local.ProvisionedByCredentialId);
        Assert.NotEqual("\"1\"", firstEtag);
    }

    [Fact]
    public async Task Scim_etag_tracks_the_database_concurrency_version()
    {
        using var client = factory.CreateClient();
        UseBearer(client, ReadWriteToken);
        var createResponse = await PostUserAsync(client, "version.user", "version-external");
        using var created = await AssertScimResponseAsync(createResponse, "urn:ietf:params:scim:schemas:core:2.0:User");
        var userId = created.RootElement.GetProperty("id").GetGuid();
        var createEtag = createResponse.Headers.ETag!.Tag;
        Assert.Equal(createEtag, created.RootElement.GetProperty("meta").GetProperty("version").GetString());

        var patchResponse = await PatchAsync(client, userId, createEtag,
            """{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"title","value":"Engineer"}]}""");
        patchResponse.EnsureSuccessStatusCode();
        Assert.NotEqual(createEtag, patchResponse.Headers.ETag!.Tag);
    }

    [Fact]
    public async Task Scim_optimistic_concurrency_conflict_returns_412_without_overwriting_stored_state()
    {
        using var client = factory.CreateClient();
        UseBearer(client, ReadWriteToken);
        var createResponse = await PostUserAsync(client, "conflict.user", "conflict-external");
        using var created = await AssertScimResponseAsync(createResponse, "urn:ietf:params:scim:schemas:core:2.0:User");
        var userId = created.RootElement.GetProperty("id").GetGuid();
        var createEtag = createResponse.Headers.ETag!.Tag;

        factory.Users.FailNextUpdateWithConcurrency = true;
        var response = await PatchAsync(client, userId, createEtag,
            """{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"title","value":"Stale update"}]}""");

        Assert.Equal(HttpStatusCode.PreconditionFailed, response.StatusCode);
        var stored = Assert.Single(factory.Users.Users, user => user.Id == userId);
        Assert.Null(stored.Title);
        Assert.Equal(createEtag, $"\"{stored.Version}\"");
    }

    [Fact]
    public async Task Stale_etag_rejects_patch_without_changing_the_user()
    {
        using var client = factory.CreateClient();
        UseBearer(client, ReadWriteToken);
        var createResponse = await PostUserAsync(client, "etag.user", "etag-external");
        using var created = await AssertScimResponseAsync(createResponse, "urn:ietf:params:scim:schemas:core:2.0:User");
        var userId = created.RootElement.GetProperty("id").GetGuid();

        var response = await PatchAsync(client, userId, "\"1\"",
            """{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false}]}""");

        Assert.Equal(HttpStatusCode.PreconditionFailed, response.StatusCode);
        using var document = await AssertScimResponseAsync(response, "urn:ietf:params:scim:api:messages:2.0:Error");
        Assert.Contains("ETag", document.RootElement.GetProperty("detail").GetString());
        Assert.True(Assert.Single(factory.Users.Users).IsActive);
    }

    private static string AuditConnection()
    {
        var connection = Environment.GetEnvironmentVariable(PostgreSqlTimestampTests.ConnectionVariable)!;
        var settings = new NpgsqlConnectionStringBuilder(connection);
        Assert.True(settings.Host is "localhost" or "127.0.0.1"
            && settings.Database!.EndsWith("_utc_regression", StringComparison.Ordinal));
        return connection;
    }

    [PostgreSqlTheory]
    [InlineData(true)]
    public async Task Scim_write_persists_the_acting_credential_and_created_user(bool _)
    {
        var connection = AuditConnection();
        using var app = factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
        {
            services.AddScoped(_ => new Persistence.DbContext(new DbContextOptionsBuilder<Persistence.DbContext>()
                .UseNpgsql(connection).Options));
        }));
        using var client = app.CreateClient();
        UseBearer(client, ReadWriteToken);
        using var response = await PostUserAsync(client, "test-audit", "audit-external");
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        using var created = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        await using var db = new NpgsqlConnection(connection);
        await db.OpenAsync();
        await using var command = new NpgsqlCommand("""
            DELETE FROM nexusauth.administrative_audit_logs
            WHERE target_id = @target AND authentication = 'SCIM'
            RETURNING credential_id, audit_action, audit_outcome, changes
            """, db);
        command.Parameters.AddWithValue("target", created.RootElement.GetProperty("id").GetGuid());
        await using var reader = await command.ExecuteReaderAsync();
        Assert.True(await reader.ReadAsync());
        Assert.Equal(TestScimCredentialService.ReadWriteCredentialId, reader.GetGuid(0));
        Assert.Equal("Scim.CreateUser", reader.GetString(1));
        Assert.Equal("Succeeded", reader.GetString(2));
        Assert.DoesNotContain("test-audit", reader.GetString(3));
        Assert.False(await reader.ReadAsync());
    }

    [PostgreSqlTheory]
    [InlineData(401)]
    [InlineData(403)]
    [InlineData(412)]
    public async Task Scim_delete_audits_denials_and_only_the_changes_saved_before_a_failure(int status)
    {
        var options = new DbContextOptionsBuilder<Persistence.DbContext>().UseNpgsql(AuditConnection()).Options;
        await using var db = new Persistence.DbContext(options);
        var credential = ScimServicePrincipalCredential.Create($"audit-{Guid.NewGuid():N}").Entity;
        var user = User.Create($"audit-{Guid.NewGuid():N}", "test-fixture", "Test",
            provisionedByCredentialId: credential.Id);
        db.Add(credential);
        db.Add(user);
        await db.SaveChangesAsync();
        try
        {
            using var app = factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            {
                services.AddScoped(_ => new Persistence.DbContext(options));
                services.AddScoped<IUserRepository>(provider =>
                    new UserRepository(new TestUnitOfWork(provider.GetRequiredService<Persistence.DbContext>())));
                if (status == 412)
                {
                    services.AddSingleton(HardeningProxy.Create<IScimCredentialService>((_, _) =>
                        new ScimCredentialAuthorization(ScimCredentialValidationResult.Granted, credential.Id)));
                    services.AddSingleton(HardeningProxy.Create<ISsoSessionService>((_, _) =>
                        throw new DbUpdateConcurrencyException("Injected failure after account disable")));
                }
            }));
            using var client = app.CreateClient();
            if (status != 401)
                UseBearer(client, status == 403 ? ReadOnlyToken : ReadWriteToken);
            using var response = await client.DeleteAsync($"/scim/v2/Users/{user.Id}");
            Assert.Equal(status, (int)response.StatusCode);
            await db.Entry(user).ReloadAsync();
            Assert.Equal(status != 412, user.IsActive);
            await using var connection = new NpgsqlConnection(AuditConnection());
            await connection.OpenAsync();
            await using var command = new NpgsqlCommand("""
                SELECT credential_id, audit_outcome, changes FROM nexusauth.administrative_audit_logs
                WHERE target_id = @id AND audit_action = 'Scim.DeleteUser'
                """, connection);
            command.Parameters.AddWithValue("id", user.Id);
            await using var reader = await command.ExecuteReaderAsync();
            Assert.True(await reader.ReadAsync());
            if (status == 401)
                Assert.True(reader.IsDBNull(0));
            else
                Assert.Equal(status == 403 ? TestScimCredentialService.ReadOnlyCredentialId : credential.Id, reader.GetGuid(0));
            Assert.Equal(status == 412 ? "Failed" : "Denied", reader.GetString(1));
            var summary = reader.GetString(2);
            if (status == 412)
            {
                Assert.Contains("User.IsActive True->False", summary);
                Assert.DoesNotContain("User.Deleted", summary);
            }
            else
                Assert.Empty(summary);
            Assert.False(await reader.ReadAsync());
        }
        finally
        {
            await db.Database.ExecuteSqlInterpolatedAsync($"DELETE FROM nexusauth.administrative_audit_logs WHERE target_id = {user.Id}");
            await db.Users.Where(u => u.Id == user.Id).ExecuteDeleteAsync();
            await db.ScimServicePrincipalCredentials.Where(c => c.Id == credential.Id).ExecuteDeleteAsync();
        }
    }

    private sealed class TestUnitOfWork(Persistence.DbContext context) : IUnitOfWork
    {
        public ILuckDbContext GetLuckDbContext() => context;
        public Task<int> CommitAsync(CancellationToken ct = default) => context.SaveChangesAsync(ct);
    }

    private static async Task<HttpResponseMessage> PostUserAsync(HttpClient client, string userName, string externalId, string? email = null)
    {
        var emailJson = email is null ? "[]" : $$"""[{"value":"{{email}}","primary":true}]""";
        var body = $$"""{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"{{userName}}","externalId":"{{externalId}}","active":true,"name":{"givenName":"Alice","familyName":"Example"},"emails":{{emailJson}}}""";
        using var request = ScimRequest(HttpMethod.Post, "/scim/v2/Users", body);
        return await client.SendAsync(request);
    }

    private static async Task<HttpResponseMessage> PatchAsync(HttpClient client, Guid userId, string etag, string body)
    {
        using var request = ScimRequest(HttpMethod.Patch, $"/scim/v2/Users/{userId}", body, etag);
        return await client.SendAsync(request);
    }

    private static HttpRequestMessage ScimRequest(HttpMethod method, string path, string? body, string? etag = null)
    {
        var request = new HttpRequestMessage(method, path);
        if (body is not null)
            request.Content = new StringContent(body, Encoding.UTF8, "application/scim+json");
        if (etag is not null)
            request.Headers.TryAddWithoutValidation("If-Match", etag);
        return request;
    }

    private static void UseBearer(HttpClient client, string token) =>
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

    private static async Task<JsonDocument> AssertScimResponseAsync(HttpResponseMessage response, string schema)
    {
        Assert.Equal("application/scim+json", response.Content.Headers.ContentType?.MediaType);
        var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.Contains(schema, document.RootElement.GetProperty("schemas").EnumerateArray().Select(item => item.GetString()));
        return document;
    }
}

public sealed class ScimProvisioningFactory : SyntheticHostWebApplicationFactory
{
    public InMemoryScimUserRepository Users { get; } = new();
    public AuditLogger Audit { get; } = new();

    public sealed class AuditLogger : ILogger<ScimWriteAuditAttribute>
    {
        public ConcurrentQueue<string> Messages { get; } = new();
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel level) => true;
        public void Log<TState>(LogLevel level, EventId id, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter) => Messages.Enqueue(formatter(state, exception));
    }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        base.ConfigureWebHost(builder);
        builder.UseEnvironment("Development")
            .UseTestSetting("BootstrapAdmin:Username", string.Empty)
            .UseTestSetting("BootstrapAdmin:Password", string.Empty)
            .ConfigureTestServices(services =>
            {
                services.Remove(services.Single(descriptor => descriptor.ImplementationType == typeof(BootstrapAdminHostedService)));
                services.RemoveAll<IUserRepository>();
                services.RemoveAll<IRefreshTokenRepository>();
                services.RemoveAll<ISsoSessionService>();
                services.RemoveAll<IScimCredentialService>();
                services.RemoveAll<IScimUserService>();
                services.AddSingleton<ILogger<ScimWriteAuditAttribute>>(Audit);
                services.AddSingleton(Users);
                services.AddSingleton<IUserRepository>(provider => provider.GetRequiredService<InMemoryScimUserRepository>());
                services.AddSingleton(NoOpProxy.Create<IRefreshTokenRepository>());
                services.AddSingleton<ISsoSessionService, NoOpSsoSessionService>();
                services.AddSingleton<IScimCredentialService, TestScimCredentialService>();
                services.AddScoped<IScimUserService, ScimUserService>();
            });
    }
}

public sealed class InMemoryScimUserRepository : IUserRepository
{
    private readonly List<User> users = [];
    private readonly object gate = new();
    private readonly HashSet<Guid> pendingPrecisionRoundTrip = [];
    private uint versionSequence = 1000;

    public bool FailNextUpdateWithConcurrency { get; set; }

    public IReadOnlyList<User> Users
    {
        get { lock (gate) return users.ToArray(); }
    }

    public void Reset()
    {
        lock (gate)
        {
            users.Clear();
            pendingPrecisionRoundTrip.Clear();
            versionSequence = 1000;
            FailNextUpdateWithConcurrency = false;
        }
    }

    public Task<User?> FindByUsernameAsync(string username, CancellationToken ct = default) =>
        Task.FromResult<User?>(Snapshot().FirstOrDefault(user => user.Username == username));

    public Task<User?> FindByExternalIdAsync(string externalId, CancellationToken ct = default) =>
        Task.FromResult<User?>(Snapshot().FirstOrDefault(user => user.ExternalId == externalId.Trim()));

    public Task<User?> FindScimByExternalIdAsync(Guid provisionedByCredentialId, string externalId, CancellationToken ct = default) =>
        Task.FromResult<User?>(Snapshot().FirstOrDefault(user =>
            user.ProvisionedByCredentialId == provisionedByCredentialId && user.ExternalId == externalId.Trim()));

    public Task<User?> FindByEmailAsync(string email, CancellationToken ct = default) =>
        Task.FromResult<User?>(Snapshot().FirstOrDefault(user => user.Email == email.ToLowerInvariant()));

    public Task<User?> FindByPhoneNumberAsync(string phoneNumber, CancellationToken ct = default) =>
        Task.FromResult<User?>(Snapshot().FirstOrDefault(user => user.PhoneNumber == phoneNumber));

    public Task<User?> FindByIdAsync(Guid id, CancellationToken ct = default)
    {
        lock (gate)
        {
            var user = users.FirstOrDefault(item => item.Id == id);
            if (user is not null && pendingPrecisionRoundTrip.Remove(id))
                TruncateUpdatedAtToPostgresPrecision(user);
            return Task.FromResult<User?>(FailNextUpdateWithConcurrency && user is not null ? Clone(user) : user);
        }
    }

    public Task<IUserAuthenticationAttempt?> BeginAuthenticationAttemptAsync(Guid userId, CancellationToken ct = default) =>
        Task.FromResult<IUserAuthenticationAttempt?>(null);

    public Task<(IReadOnlyList<User> Items, int Total)> GetScimPagedAsync(string? userName, string? externalId,
        bool? isActive, string? email, int startIndex, int count, CancellationToken ct = default)
    {
        var query = Snapshot().Where(user => !user.IsSystemAccount);
        if (!string.IsNullOrWhiteSpace(userName)) query = query.Where(user => user.Username == userName);
        if (!string.IsNullOrWhiteSpace(externalId)) query = query.Where(user => user.ExternalId == externalId);
        if (isActive.HasValue) query = query.Where(user => user.IsActive == isActive.Value);
        if (!string.IsNullOrWhiteSpace(email)) query = query.Where(user => user.Email == email.ToLowerInvariant());
        var filtered = query.ToArray();
        return Task.FromResult(((IReadOnlyList<User>)filtered.Skip(startIndex - 1).Take(count).ToArray(), filtered.Length));
    }

    public Task<(IReadOnlyList<User> Items, int Total)> GetScimPagedAsync(Guid provisionedByCredentialId,
        string? userName, string? externalId, bool? isActive, string? email, int startIndex, int count,
        CancellationToken ct = default)
    {
        var query = Snapshot().Where(user =>
            user.ProvisionedByCredentialId == provisionedByCredentialId && !user.IsSystemAccount);
        if (!string.IsNullOrWhiteSpace(userName)) query = query.Where(user => user.Username == userName);
        if (!string.IsNullOrWhiteSpace(externalId)) query = query.Where(user => user.ExternalId == externalId);
        if (isActive.HasValue) query = query.Where(user => user.IsActive == isActive.Value);
        if (!string.IsNullOrWhiteSpace(email)) query = query.Where(user => user.Email == email.ToLowerInvariant());
        var filtered = query.ToArray();
        return Task.FromResult(((IReadOnlyList<User>)filtered.Skip(startIndex - 1).Take(count).ToArray(), filtered.Length));
    }

    public Task<(IReadOnlyList<User> Items, int Total)> GetAdminPagedAsync(string? keyword, bool? isActive,
        int page, int pageSize, CancellationToken ct = default) => throw new NotSupportedException();

    public Task AddAsync(User user, CancellationToken ct = default)
    {
        lock (gate)
        {
            users.Add(user);
            SetVersion(user, ++versionSequence);
            pendingPrecisionRoundTrip.Add(user.Id);
        }
        return Task.CompletedTask;
    }

    public Task UpdateAsync(User user, CancellationToken ct = default)
    {
        lock (gate)
        {
            if (FailNextUpdateWithConcurrency)
            {
                FailNextUpdateWithConcurrency = false;
                return Task.FromException(new DbUpdateConcurrencyException("Simulated concurrent SCIM update."));
            }
            SetVersion(user, ++versionSequence);
        }
        return Task.CompletedTask;
    }

    public Task DeleteAsync(User user, CancellationToken ct = default)
    {
        lock (gate) users.Remove(user);
        return Task.CompletedTask;
    }

    public Task<User?> RegisterFailedLoginAsync(Guid userId, int failureLimit, TimeSpan lockoutDuration,
        DateTimeOffset now, CancellationToken ct = default) => throw new NotSupportedException();

    public Task ResetLoginFailuresAsync(Guid userId, DateTimeOffset now, CancellationToken ct = default) =>
        throw new NotSupportedException();

    public Task<bool> TryResetLoginFailuresAsync(Guid userId, DateTimeOffset? expectedTokenInvalidBefore, DateTimeOffset now, CancellationToken ct = default) =>
        throw new NotSupportedException();

    public User? Find(Guid primaryKey) => Snapshot().FirstOrDefault(user => user.Id == primaryKey);
    public ValueTask<User?> FindAsync(Guid primaryKey) => ValueTask.FromResult(Find(primaryKey));
    public Task<User?> FindAsync(Expression<Func<User, bool>> predicate) =>
        Task.FromResult(Snapshot().AsQueryable().FirstOrDefault(predicate));
    public IQueryable<User> FindAll() => Snapshot().AsQueryable();
    public IQueryable<User> FindAll(Expression<Func<User, bool>> predicate) => Snapshot().AsQueryable().Where(predicate);
    public void Attach(User entity) { }
    public void Add(User entity) => AddAsync(entity).GetAwaiter().GetResult();
    public void Update(User entity) => throw new InvalidOperationException("SCIM updates must persist tracked changes through UpdateAsync.");
    public void Remove(User entity) => DeleteAsync(entity).GetAwaiter().GetResult();

    private User[] Snapshot()
    {
        lock (gate) return users.ToArray();
    }

    private static void TruncateUpdatedAtToPostgresPrecision(User user)
    {
        var ticks = user.UpdatedAt.UtcTicks - user.UpdatedAt.UtcTicks % TimeSpan.TicksPerMicrosecond;
        typeof(User).GetProperty(nameof(User.UpdatedAt))!.SetValue(user, new DateTimeOffset(ticks, TimeSpan.Zero));
    }

    private static void SetVersion(User user, uint version) =>
        typeof(User).GetProperty(nameof(User.Version))!.SetValue(user, version);

    private static User Clone(User user) =>
        (User)typeof(object)
            .GetMethod("MemberwiseClone", BindingFlags.Instance | BindingFlags.NonPublic)!
            .Invoke(user, null)!;
}

public sealed class TestScimCredentialService : IScimCredentialService
{
    public const string SecondReadWriteToken = "integration-second-read-write-token";
    public static readonly Guid ReadWriteCredentialId = Guid.Parse("10000000-0000-0000-0000-000000000001");
    public static readonly Guid ReadOnlyCredentialId = Guid.Parse("10000000-0000-0000-0000-000000000002");
    public static readonly Guid SecondReadWriteCredentialId = Guid.Parse("10000000-0000-0000-0000-000000000003");

    public async Task<bool> ValidateAsync(string rawToken, string requiredScope, CancellationToken ct = default) =>
        (await AuthenticateAsync(rawToken, requiredScope, ct)).Result == ScimCredentialValidationResult.Granted;

    public async Task<ScimCredentialValidationResult> AuthorizeAsync(string rawToken, string requiredScope, CancellationToken ct = default) =>
        (await AuthenticateAsync(rawToken, requiredScope, ct)).Result;

    public Task<ScimCredentialAuthorization> AuthenticateAsync(string rawToken, string requiredScope, CancellationToken ct = default) =>
        Task.FromResult(rawToken switch
        {
            "integration-read-write-token" => new ScimCredentialAuthorization(
                ScimCredentialValidationResult.Granted, ReadWriteCredentialId),
            SecondReadWriteToken when requiredScope is "scim:read" or "scim:write" => new ScimCredentialAuthorization(
                ScimCredentialValidationResult.Granted, SecondReadWriteCredentialId),
            "integration-read-only-token" => requiredScope == "scim:read"
                ? new ScimCredentialAuthorization(ScimCredentialValidationResult.Granted, ReadOnlyCredentialId)
                : new ScimCredentialAuthorization(ScimCredentialValidationResult.InsufficientScope)
                    { DeniedCredentialId = ReadOnlyCredentialId },
            _ => new ScimCredentialAuthorization(ScimCredentialValidationResult.InvalidToken),
        });

    public Task<ScimCredentialCreated> CreateAsync(string name, IReadOnlyCollection<string>? scopes,
        DateTimeOffset? expiresAt, CancellationToken ct = default) => throw new NotSupportedException();
    public Task<IReadOnlyList<ScimCredentialSummary>> GetAllAsync(CancellationToken ct = default) => throw new NotSupportedException();
    public Task<ScimCredentialSummary?> UpdateAsync(Guid id, string name, IReadOnlyCollection<string>? scopes,
        DateTimeOffset? expiresAt, bool isActive, CancellationToken ct = default) => throw new NotSupportedException();
    public Task<bool> RevokeAsync(Guid id, CancellationToken ct = default) => throw new NotSupportedException();
}

public sealed class NoOpSsoSessionService : ISsoSessionService
{
    public Task<Guid> CreateAsync(Guid userId, TimeSpan lifetime, CancellationToken ct = default) => Task.FromResult(Guid.NewGuid());
    public Task<bool> IsActiveAsync(Guid sessionId, Guid userId, CancellationToken ct = default) => Task.FromResult(true);
    public Task RevokeAsync(Guid sessionId, Guid userId, CancellationToken ct = default) => Task.CompletedTask;
    public Task RevokeAllForUserAsync(Guid userId, CancellationToken ct = default) => Task.CompletedTask;
}

public class NoOpProxy : DispatchProxy
{
    public static T Create<T>() where T : class => DispatchProxy.Create<T, NoOpProxy>();

    protected override object? Invoke(System.Reflection.MethodInfo? targetMethod, object?[]? args)
    {
        if (targetMethod?.ReturnType == typeof(Task)) return Task.CompletedTask;
        if (targetMethod?.ReturnType == typeof(ValueTask)) return ValueTask.CompletedTask;
        if (targetMethod?.ReturnType.IsGenericType == true && targetMethod.ReturnType.GetGenericTypeDefinition() == typeof(Task<>))
        {
            var resultType = targetMethod.ReturnType.GetGenericArguments()[0];
            var result = resultType.IsValueType ? Activator.CreateInstance(resultType) : null;
            return typeof(Task).GetMethod(nameof(Task.FromResult))!.MakeGenericMethod(resultType).Invoke(null, [result]);
        }
        throw new NotSupportedException(targetMethod?.Name);
    }
}
