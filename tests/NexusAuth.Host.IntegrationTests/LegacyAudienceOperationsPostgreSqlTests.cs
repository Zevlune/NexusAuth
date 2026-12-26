using System.Globalization;
using System.Net;
using System.Text.RegularExpressions;
using Luck.Framework.UnitOfWorks;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using NexusAuth.Application.Clients;
using NexusAuth.Application.Services.Authorization;
using NexusAuth.Application.Services.Security;
using NexusAuth.Application.Users;
using NexusAuth.Domain.AggregateRoots.ApiResources;
using NexusAuth.Domain.AggregateRoots.OAuthClients;
using NexusAuth.Domain.AggregateRoots.Users;
using NexusAuth.Domain.Entities;
using NexusAuth.Domain.Repositories;
using NexusAuth.Host.Controllers;
using NexusAuth.Persistence.Repositories;
using Npgsql;
using Xunit;
using AuthDbContext = NexusAuth.Persistence.DbContext;

namespace NexusAuth.Host.IntegrationTests;

[Collection(EmailVerificationCodePostgreSqlCollection.Name)]
public sealed class LegacyAudienceOperationsPostgreSqlTests
{
    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task Cleanup_requires_new_consent_before_authorization(bool _)
    {
        await using var context = CreateContext();
        await using var transaction = await context.Database.BeginTransactionAsync();
        var suffix = Guid.NewGuid().ToString("N");
        var audience = $"legacy-{suffix}.api";
        var scope = $"openid {audience}";
        var otherScope = $"openid {audience}.other";
        const string redirectUri = "https://client.example.test/callback";
        var client = OAuthClient.Create($"client-{suffix}", "Client", redirectUris: [redirectUri], requireConsent: true);
        var user = User.Create($"user-{suffix}", "Test-password-only-123!", "User");
        context.AddRange(client, user, ApiResource.Create($"resource-{suffix}", "Resource", audience),
            ConsentGrant.Create(user.Id, client.ClientId, scope, null),
            ConsentGrant.Create(user.Id, client.ClientId, otherScope, null));
        await context.SaveChangesAsync();
        var unitOfWork = new TestUnitOfWork(context);
        var store = new ConsentStore(unitOfWork);
        var clientService = HardeningProxy.Create<IClientService>((method, arguments) => method.Name switch
        {
            nameof(IClientService.ValidateClientRedirectUriAsync) => ClientValidationResult.Success(),
            nameof(IClientService.ValidateClientForAuthorizationAsync) => ClientValidationResult.Success(client),
            nameof(IClientService.ValidateScopesAsync) => ScopeValidationResult.Success((string)arguments![1]!),
            _ => null,
        });
        using var baseFactory = new SyntheticHostWebApplicationFactory();
        using var harness = new ConsentPageTestHarness(baseFactory);
        using var app = harness.Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
        {
            services.RemoveAll<IUserService>();
            services.AddSingleton(HardeningProxy.Create<IUserService>((method, arguments) =>
                method.Name == nameof(IUserService.FindByIdAsync) && (Guid)arguments![0]! == user.Id ? user : null));
            services.RemoveAll<IClientService>();
            services.AddSingleton(clientService);
            services.RemoveAll<IConsentStore>();
            services.AddSingleton<IConsentStore>(store);
            services.RemoveAll<IAuthorizationService>();
            services.AddScoped<IAuthorizationService>(provider => new AuthorizationService(
                new AuthorizationCodeRepository(unitOfWork), clientService,
                provider.GetRequiredService<ISecurityPolicyService>(),
                provider.GetRequiredService<ILogger<AuthorizationService>>()));
        }));
        using var browser = app.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        browser.DefaultRequestHeaders.Add("X-Test-User", user.Id.ToString());
        string Authorize(string requestedScope, string? prompt = null) => QueryHelpers.AddQueryString("/connect/authorize",
            new Dictionary<string, string?>
            {
                ["response_type"] = "code", ["client_id"] = client.ClientId, ["redirect_uri"] = redirectUri,
                ["scope"] = requestedScope, ["state"] = "test-state", ["prompt"] = prompt,
                ["code_challenge"] = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", ["code_challenge_method"] = "S256",
            }.Where(pair => pair.Value is not null).ToDictionary(pair => pair.Key, pair => pair.Value));

        using var before = await browser.GetAsync(Authorize(scope, "none"));
        Assert.Equal(HttpStatusCode.Redirect, before.StatusCode);
        Assert.False(string.IsNullOrEmpty(QueryHelpers.ParseQuery(before.Headers.Location!.Query)["code"]));
        var cutoff = DateTimeOffset.UtcNow;
        context.ChangeTracker.Clear();
        await ExecuteAsync(context, audience, client.ClientId, user.Id, cutoff, "apply");

        using var denied = await browser.GetAsync(Authorize(scope, "none"));
        Assert.Equal(HttpStatusCode.Redirect, denied.StatusCode);
        Assert.Equal("consent_required", QueryHelpers.ParseQuery(denied.Headers.Location!.Query)["error"].ToString());
        using var unaffected = await browser.GetAsync(Authorize(otherScope, "none"));
        Assert.False(string.IsNullOrEmpty(QueryHelpers.ParseQuery(unaffected.Headers.Location!.Query)["code"]));

        using var authorization = await browser.GetAsync(Authorize(scope));
        Assert.Equal(HttpStatusCode.Redirect, authorization.StatusCode);
        Assert.StartsWith("/consent?", authorization.Headers.Location!.OriginalString);
        using var page = await browser.GetAsync(authorization.Headers.Location);
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        var html = await page.Content.ReadAsStringAsync();
        var form = Regex.Match(html, "<form[^>]*action=\"(?<action>[^\"]*handler=Approve[^\"]*)\"[^>]*>(?<body>.*?)</form>",
            RegexOptions.Singleline | RegexOptions.IgnoreCase);
        Assert.True(form.Success);
        var fields = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (Match input in Regex.Matches(form.Groups["body"].Value, "<input[^>]*>", RegexOptions.IgnoreCase))
        {
            var name = Regex.Match(input.Value, "name=\"(?<value>[^\"]*)\"").Groups["value"].Value;
            var value = Regex.Match(input.Value, "value=\"(?<value>[^\"]*)\"").Groups["value"].Value;
            if (!string.IsNullOrEmpty(name)) fields[name] = WebUtility.HtmlDecode(value);
        }
        fields["Remember"] = "true";
        using var approved = await browser.PostAsync(WebUtility.HtmlDecode(form.Groups["action"].Value), new FormUrlEncodedContent(fields));
        Assert.Equal(HttpStatusCode.Redirect, approved.StatusCode);
        Assert.Contains(AuthorizeController.ConsentParameterName, approved.Headers.Location!.OriginalString);
        using var result = await browser.GetAsync(approved.Headers.Location);
        Assert.Equal(HttpStatusCode.Redirect, result.StatusCode);
        Assert.Equal(redirectUri, result.Headers.Location!.GetLeftPart(UriPartial.Path));
        var rawCode = QueryHelpers.ParseQuery(result.Headers.Location.Query)["code"].ToString();
        Assert.False(string.IsNullOrEmpty(rawCode));
        Assert.True(await context.AuthorizationCodes.AsNoTracking().AnyAsync(value =>
            value.CodeHash == AuthorizationCode.Hash(rawCode) && value.UserId == user.Id && value.Scope == scope));
        Assert.True(await store.HasGrantAsync(user.Id, client.ClientId, scope, null, default));
        using var afterward = await browser.GetAsync(Authorize(scope, "none"));
        Assert.False(string.IsNullOrEmpty(QueryHelpers.ParseQuery(afterward.Headers.Location!.Query)["code"]));
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task Preview_and_targeted_cleanup_preserve_unrelated_and_new_grants(bool _)
    {
        await using var context = CreateContext();
        await using var transaction = await context.Database.BeginTransactionAsync();
        var suffix = Guid.NewGuid().ToString("N");
        var audience = $"legacy-{suffix}.api";
        var scope = $"openid {audience}";
        var otherScope = $"openid {audience}.other";
        var client = OAuthClient.Create($"client-{suffix}", "Client");
        var otherClient = OAuthClient.Create($"other-{suffix}", "Other client");
        var user = User.Create($"user-{suffix}", "Test-password-only-123!", "User");
        var otherUser = User.Create($"other-{suffix}", "Test-password-only-123!", "Other user");
        var resource = ApiResource.Create($"resource-{suffix}", "Recreated resource", audience);
        var token = RefreshToken.Create(client.ClientId, user.Id, scope).Entity;
        var prefixToken = RefreshToken.Create(client.ClientId, user.Id, otherScope).Entity;
        var otherClientToken = RefreshToken.Create(otherClient.ClientId, user.Id, scope).Entity;
        var otherUserToken = RefreshToken.Create(client.ClientId, otherUser.Id, scope).Entity;
        var code = AuthorizationCode.Create(client.ClientId, user.Id, "https://client.example.test/callback", scope).Entity;
        var device = DeviceAuthorization.Create(client.ClientId, scope).Entity;
        device.Approve(user.Id);
        var consent = ConsentGrant.Create(user.Id, client.ClientId, scope, null);
        var otherConsent = ConsentGrant.Create(user.Id, client.ClientId, otherScope, null);
        var otherClientConsent = ConsentGrant.Create(user.Id, otherClient.ClientId, scope, null);
        var otherUserConsent = ConsentGrant.Create(otherUser.Id, client.ClientId, scope, null);
        context.AddRange(client, otherClient, user, otherUser, resource, token, prefixToken,
            otherClientToken, otherUserToken, code, device, consent, otherConsent, otherClientConsent, otherUserConsent);
        await context.SaveChangesAsync();
        var cutoff = DateTimeOffset.UtcNow;
        context.ChangeTracker.Clear();
        var store = new ConsentStore(new TestUnitOfWork(context));
        var tokens = new RefreshTokenRepository(new TestUnitOfWork(context));
        var notices = new List<string>();
        ((NpgsqlConnection)context.Database.GetDbConnection()).Notice += (_, eventArgs) => notices.Add(eventArgs.Notice.MessageText);

        await ExecuteAsync(context, audience, client.ClientId, user.Id, cutoff, "preview");
        Assert.Contains("mode=preview, refresh_tokens=1, consent_grants=1, authorization_codes=1, approved_device_authorizations=1", notices);
        Assert.False((await context.RefreshTokens.AsNoTracking().SingleAsync(value => value.Id == token.Id)).IsRevoked);
        Assert.True(await store.HasGrantAsync(user.Id, client.ClientId, scope, null, default));

        await ExecuteAsync(context, audience, client.ClientId, user.Id, cutoff, "apply");
        Assert.True((await context.RefreshTokens.AsNoTracking().SingleAsync(value => value.Id == token.Id)).IsRevoked);
        Assert.Null(await tokens.RotateAsync(token.TokenHash, client.ClientId,
            RefreshToken.Create(client.ClientId, user.Id, scope).Entity));
        Assert.False(await store.HasGrantAsync(user.Id, client.ClientId, scope, null, default));
        Assert.True((await context.AuthorizationCodes.AsNoTracking().SingleAsync(value => value.Id == code.Id)).IsUsed);
        Assert.Equal(DeviceAuthorizationStatus.Denied,
            (await context.DeviceAuthorizations.AsNoTracking().SingleAsync(value => value.Id == device.Id)).Status);
        Assert.True(await store.HasGrantAsync(user.Id, client.ClientId, otherScope, null, default));
        Assert.True(await store.HasGrantAsync(user.Id, otherClient.ClientId, scope, null, default));
        Assert.True(await store.HasGrantAsync(otherUser.Id, client.ClientId, scope, null, default));
        foreach (var unaffected in new[] { prefixToken, otherClientToken, otherUserToken })
            Assert.False((await context.RefreshTokens.AsNoTracking().SingleAsync(value => value.Id == unaffected.Id)).IsRevoked);

        await store.SaveGrantAsync(user.Id, client.ClientId, scope, null, default);
        var newToken = RefreshToken.Create(client.ClientId, user.Id, scope).Entity;
        context.Add(newToken);
        await context.SaveChangesAsync();
        context.ChangeTracker.Clear();
        await ExecuteAsync(context, audience, client.ClientId, user.Id, cutoff, "apply");
        Assert.Contains("mode=apply, refresh_tokens=0, consent_grants=0, authorization_codes=0, approved_device_authorizations=0", notices);
        Assert.True(await store.HasGrantAsync(user.Id, client.ClientId, scope, null, default));
        Assert.NotNull(await tokens.RotateAsync(newToken.TokenHash, client.ClientId,
            RefreshToken.Create(client.ClientId, user.Id, scope).Entity));
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task Cleanup_rejects_missing_mode_and_outstanding_consent_requests(bool _)
    {
        await using var context = CreateContext();
        await using var transaction = await context.Database.BeginTransactionAsync();
        var suffix = Guid.NewGuid().ToString("N");
        var audience = $"legacy-{suffix}.api";
        var client = OAuthClient.Create($"client-{suffix}", "Client");
        var user = User.Create($"user-{suffix}", "Test-password-only-123!", "User");
        var resource = ApiResource.Create($"resource-{suffix}", "Recreated resource", audience);
        context.AddRange(client, user, resource);
        await context.SaveChangesAsync();
        var cutoff = DateTimeOffset.UtcNow;
        var store = new ConsentStore(new TestUnitOfWork(context));

        await transaction.CreateSavepointAsync("invalid_mode");
        await Assert.ThrowsAsync<PostgresException>(() => ExecuteAsync(context, audience, client.ClientId, user.Id, cutoff, ""));
        await transaction.RollbackToSavepointAsync("invalid_mode");
        await store.CreateRequestAsync(user.Id, "?client_id=example", default);
        await transaction.CreateSavepointAsync("outstanding_consent");
        await Assert.ThrowsAsync<PostgresException>(() => ExecuteAsync(context, audience, client.ClientId, user.Id, cutoff, "apply"));
        await transaction.RollbackToSavepointAsync("outstanding_consent");
    }

    private static async Task ExecuteAsync(AuthDbContext context, string audience, string client, Guid user,
        DateTimeOffset cutoff, string mode)
    {
        var userText = user.ToString("D");
        var cutoffText = cutoff.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'", CultureInfo.InvariantCulture);
        await context.Database.ExecuteSqlInterpolatedAsync($"""
            SELECT set_config('nexusauth.legacy_audience', {audience}, true),
                   set_config('nexusauth.legacy_client', {client}, true),
                   set_config('nexusauth.legacy_user', {userText}, true),
                   set_config('nexusauth.legacy_cutoff', {cutoffText}, true),
                   set_config('nexusauth.legacy_mode', {mode}, true)
            """);
        await using var command = context.Database.GetDbConnection().CreateCommand();
        command.Transaction = context.Database.CurrentTransaction!.GetDbTransaction();
        command.CommandText = await File.ReadAllTextAsync(FindScript());
        await command.ExecuteNonQueryAsync();
    }

    private static string FindScript()
    {
        for (var directory = new DirectoryInfo(AppContext.BaseDirectory); directory is not null; directory = directory.Parent)
        {
            var path = Path.Combine(directory.FullName, "database", "operations", "legacy_audience_grants.sql");
            if (File.Exists(path))
                return path;
        }

        throw new FileNotFoundException("Could not locate legacy_audience_grants.sql.");
    }

    private static AuthDbContext CreateContext()
    {
        var connection = Environment.GetEnvironmentVariable(PostgreSqlTimestampTests.ConnectionVariable)
            ?? throw new InvalidOperationException("Set the isolated PostgreSQL test connection.");
        var settings = new NpgsqlConnectionStringBuilder(connection);
        if (settings.Host is not "localhost" and not "127.0.0.1"
            || settings.Database?.EndsWith("_utc_regression", StringComparison.Ordinal) != true)
            throw new InvalidOperationException("An isolated local *_utc_regression database is required.");
        return new AuthDbContext(new DbContextOptionsBuilder<AuthDbContext>().UseNpgsql(connection).Options);
    }

    private sealed class TestUnitOfWork(AuthDbContext context) : IUnitOfWork
    {
        public ILuckDbContext GetLuckDbContext() => context;
        public Task<int> CommitAsync(CancellationToken ct = default) => context.SaveChangesAsync(ct);
    }
}
