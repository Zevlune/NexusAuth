using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using NexusAuth.Application;
using NexusAuth.Application.Clients;
using NexusAuth.Application.Services.ApiResources;
using NexusAuth.Application.Services.OpenApi;
using NexusAuth.Domain.AggregateRoots.ApiResources;
using NexusAuth.Domain.AggregateRoots.OAuthClients;
using NexusAuth.Domain.Entities;
using NexusAuth.Shared.OAuth;
using Xunit;

namespace NexusAuth.Host.IntegrationTests;

public sealed class OpenApiEndpointTests : IClassFixture<OpenApiFactory>
{
    private readonly OpenApiFactory factory;

    public OpenApiEndpointTests(OpenApiFactory factory) => this.factory = factory;

    [Fact]
    public async Task Application_credential_reads_applications_without_management_secrets()
    {
        using var client = factory.CreateClient();
        UseBearer(client, OpenApiFactory.ApplicationToken);

        var response = await client.GetAsync("/openapi/v1/applications?keyword=permission-center-001");

        response.EnsureSuccessStatusCode();
        AssertNoPagingHeaders(response);
        using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        var application = Assert.Single(document.RootElement.EnumerateArray());
        Assert.Equal("permission-center-001", application.GetProperty("clientId").GetString());
        Assert.Equal("Permission Center 001", application.GetProperty("clientName").GetString());
        Assert.False(application.TryGetProperty("credentials", out _));
        Assert.False(application.TryGetProperty("redirectUris", out _));
        Assert.False(application.TryGetProperty("allowedScopes", out _));
    }

    [Fact]
    public async Task Service_resource_credential_reads_service_resources()
    {
        using var client = factory.CreateClient();
        UseBearer(client, OpenApiFactory.ServiceResourceToken);

        var response = await client.GetAsync("/openapi/v1/service-resources?keyword=permission-center-001");

        response.EnsureSuccessStatusCode();
        AssertNoPagingHeaders(response);
        using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        var resource = Assert.Single(document.RootElement.EnumerateArray());
        Assert.Equal("permission-center-001", resource.GetProperty("name").GetString());
        Assert.Equal("permission-center-001", resource.GetProperty("audience").GetString());
    }

    [Theory]
    [InlineData(ApplicationsPath, OpenApiFactory.ApplicationToken)]
    [InlineData(ServiceResourcesPath, OpenApiFactory.ServiceResourceToken)]
    public async Task Request_without_paging_parameters_returns_the_complete_active_directory(string path, string token)
    {
        using var client = factory.CreateClient();
        UseBearer(client, token);

        var response = await client.GetAsync(path);

        response.EnsureSuccessStatusCode();
        AssertNoPagingHeaders(response);
        var entries = await ReadArrayAsync(response);
        Assert.Equal(OpenApiDirectoryFixtures.ActiveCount, entries.Length);
        var ids = entries.Select(entry => entry.GetProperty("id").GetGuid()).ToHashSet();
        Assert.Equal(OpenApiDirectoryFixtures.ActiveCount, ids.Count);
        Assert.Empty(ids.Intersect(OpenApiDirectoryFixtures.InactiveIds));
    }

    [Theory]
    [InlineData(ApplicationsPath, OpenApiFactory.ApplicationToken, "?page=1", 1, 100, OpenApiDirectoryFixtures.ActiveCount, 2, 100)]
    [InlineData(ApplicationsPath, OpenApiFactory.ApplicationToken, "?pageSize=10", 1, 10, OpenApiDirectoryFixtures.ActiveCount, 11, 10)]
    [InlineData(ApplicationsPath, OpenApiFactory.ApplicationToken, "?keyword=permission-center&page=0&pageSize=0", 1, 1, OpenApiDirectoryFixtures.MatchingActiveCount, OpenApiDirectoryFixtures.MatchingActiveCount, 1)]
    [InlineData(ApplicationsPath, OpenApiFactory.ApplicationToken, "?keyword=permission-center&page=1&pageSize=1000", 1, 100, OpenApiDirectoryFixtures.MatchingActiveCount, 2, 100)]
    [InlineData(ServiceResourcesPath, OpenApiFactory.ServiceResourceToken, "?page=1", 1, 100, OpenApiDirectoryFixtures.ActiveCount, 2, 100)]
    [InlineData(ServiceResourcesPath, OpenApiFactory.ServiceResourceToken, "?pageSize=10", 1, 10, OpenApiDirectoryFixtures.ActiveCount, 11, 10)]
    [InlineData(ServiceResourcesPath, OpenApiFactory.ServiceResourceToken, "?keyword=permission-center&page=0&pageSize=0", 1, 1, OpenApiDirectoryFixtures.MatchingActiveCount, OpenApiDirectoryFixtures.MatchingActiveCount, 1)]
    [InlineData(ServiceResourcesPath, OpenApiFactory.ServiceResourceToken, "?keyword=permission-center&page=1&pageSize=1000", 1, 100, OpenApiDirectoryFixtures.MatchingActiveCount, 2, 100)]
    public async Task Paged_request_uses_normalized_page_and_page_size(
        string path,
        string token,
        string query,
        int expectedPage,
        int expectedPageSize,
        int expectedTotal,
        int expectedTotalPages,
        int expectedItemCount)
    {
        using var client = factory.CreateClient();
        UseBearer(client, token);

        var response = await client.GetAsync(path + query);

        response.EnsureSuccessStatusCode();
        Assert.Equal(expectedPage, ReadPagingHeader(response, "X-Page"));
        Assert.Equal(expectedPageSize, ReadPagingHeader(response, "X-Page-Size"));
        Assert.Equal(expectedTotal, ReadPagingHeader(response, "X-Total-Count"));
        Assert.Equal(expectedTotalPages, ReadPagingHeader(response, "X-Total-Pages"));
        Assert.Equal(expectedItemCount, (await ReadArrayAsync(response)).Length);
    }

    [Theory]
    [InlineData(ApplicationsPath, OpenApiFactory.ApplicationToken)]
    [InlineData(ServiceResourcesPath, OpenApiFactory.ServiceResourceToken)]
    public async Task Empty_paged_result_reports_one_total_page(string path, string token)
    {
        using var client = factory.CreateClient();
        UseBearer(client, token);

        var response = await client.GetAsync(path + "?keyword=no-such-directory-entry&page=1&pageSize=25");

        response.EnsureSuccessStatusCode();
        Assert.Equal(1, ReadPagingHeader(response, "X-Page"));
        Assert.Equal(25, ReadPagingHeader(response, "X-Page-Size"));
        Assert.Equal(0, ReadPagingHeader(response, "X-Total-Count"));
        Assert.Equal(1, ReadPagingHeader(response, "X-Total-Pages"));
        Assert.Empty(await ReadArrayAsync(response));
    }

    [Theory]
    [InlineData(ApplicationsPath, OpenApiFactory.ApplicationToken)]
    [InlineData(ServiceResourcesPath, OpenApiFactory.ServiceResourceToken)]
    public async Task Full_paged_traversal_has_no_duplicate_or_missing_ids_with_equal_created_at(string path, string token)
    {
        using var client = factory.CreateClient();
        UseBearer(client, token);
        var seenIds = new HashSet<Guid>();
        var seenPageIds = new Dictionary<int, Guid[]>();
        var page = 1;
        int totalPages;

        do
        {
            var response = await client.GetAsync($"{path}?page={page}&pageSize=10");

            response.EnsureSuccessStatusCode();
            Assert.Equal(page, ReadPagingHeader(response, "X-Page"));
            Assert.Equal(10, ReadPagingHeader(response, "X-Page-Size"));
            Assert.Equal(OpenApiDirectoryFixtures.ActiveCount, ReadPagingHeader(response, "X-Total-Count"));
            totalPages = ReadPagingHeader(response, "X-Total-Pages");

            var entries = await ReadArrayAsync(response);
            Assert.All(entries, entry => Assert.Equal(
                OpenApiDirectoryFixtures.CreatedAt,
                entry.GetProperty("createdAt").GetDateTimeOffset()));
            var pageIds = entries.Select(entry => entry.GetProperty("id").GetGuid()).ToArray();
            seenPageIds[page] = pageIds;
            Assert.All(pageIds, id => Assert.True(seenIds.Add(id), $"Duplicate id {id} returned on page {page}."));
            page++;
        }
        while (page <= totalPages);

        Assert.Equal(11, totalPages);
        Assert.Equal(OpenApiDirectoryFixtures.ActiveCount, seenIds.Count);
        Assert.Empty(seenPageIds[1].Intersect(seenPageIds[2]));
        Assert.True(seenIds.SetEquals(OpenApiDirectoryFixtures.ExpectedActiveIds(path)));
    }

    [Theory]
    [InlineData("/openapi/v1/applications")]
    [InlineData("/openapi/v1/service-resources")]
    public async Task Missing_or_unknown_credential_is_rejected(string path)
    {
        using (var anonymous = factory.CreateClient())
        {
            var response = await anonymous.GetAsync(path);
            await AssertInvalidTokenAsync(response);
        }

        using var client = factory.CreateClient();
        UseBearer(client, "unknown-token");
        await AssertInvalidTokenAsync(await client.GetAsync(path));
    }

    [Fact]
    public async Task Credential_cannot_cross_the_target_type_boundary()
    {
        using (var applicationClient = factory.CreateClient())
        {
            UseBearer(applicationClient, OpenApiFactory.ApplicationToken);
            await AssertInvalidTokenAsync(await applicationClient.GetAsync("/openapi/v1/service-resources"));
        }

        using var resourceClient = factory.CreateClient();
        UseBearer(resourceClient, OpenApiFactory.ServiceResourceToken);
        await AssertInvalidTokenAsync(await resourceClient.GetAsync("/openapi/v1/applications"));
    }

    [Theory]
    [InlineData(OpenApiFactory.ExpiredApplicationToken)]
    [InlineData(OpenApiFactory.RevokedApplicationToken)]
    public async Task Expired_or_revoked_credential_is_rejected(string token)
    {
        using var client = factory.CreateClient();
        UseBearer(client, token);
        await AssertInvalidTokenAsync(await client.GetAsync("/openapi/v1/applications"));
    }

    private static void UseBearer(HttpClient client, string token) =>
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

    private static async Task<JsonElement[]> ReadArrayAsync(HttpResponseMessage response)
    {
        using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        return document.RootElement.EnumerateArray().Select(element => element.Clone()).ToArray();
    }

    private static int ReadPagingHeader(HttpResponseMessage response, string name)
    {
        Assert.True(response.Headers.TryGetValues(name, out var values), $"Missing {name} response header.");
        return int.Parse(Assert.Single(values!), CultureInfo.InvariantCulture);
    }

    private static void AssertNoPagingHeaders(HttpResponseMessage response)
    {
        Assert.False(response.Headers.Contains("X-Total-Count"));
        Assert.False(response.Headers.Contains("X-Page"));
        Assert.False(response.Headers.Contains("X-Page-Size"));
        Assert.False(response.Headers.Contains("X-Total-Pages"));
    }

    private static async Task AssertInvalidTokenAsync(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.Equal("invalid_token", document.RootElement.GetProperty("error").GetString());
    }

    private const string ApplicationsPath = "/openapi/v1/applications";
    private const string ServiceResourcesPath = "/openapi/v1/service-resources";
}

public sealed class OpenApiFactory : SyntheticHostWebApplicationFactory
{
    public const string ApplicationToken = "application-directory-token";
    public const string ServiceResourceToken = "service-resource-directory-token";
    public const string ExpiredApplicationToken = "expired-application-directory-token";
    public const string RevokedApplicationToken = "revoked-application-directory-token";

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        base.ConfigureWebHost(builder);
        builder.UseEnvironment("Development")
            .UseTestSetting("BootstrapAdmin:Username", string.Empty)
            .UseTestSetting("BootstrapAdmin:Password", string.Empty)
            .ConfigureTestServices(services =>
            {
                services.Remove(services.Single(descriptor => descriptor.ImplementationType == typeof(BootstrapAdminHostedService)));
                services.RemoveAll<IOpenApiCredentialService>();
                services.RemoveAll<IClientService>();
                services.RemoveAll<IApiResourceService>();
                services.AddSingleton<IOpenApiCredentialService, TestOpenApiCredentialService>();
                services.AddSingleton<IClientService, TestOpenApiClientService>();
                services.AddSingleton<IApiResourceService, TestOpenApiResourceService>();
            });
    }
}

public sealed class TestOpenApiCredentialService : IOpenApiCredentialService
{
    public Task<bool> ValidateAsync(string rawToken, string targetType, CancellationToken ct = default) =>
        Task.FromResult((rawToken, targetType) switch
        {
            (OpenApiFactory.ApplicationToken, OpenApiCredential.TargetTypeApplication) => true,
            (OpenApiFactory.ServiceResourceToken, OpenApiCredential.TargetTypeServiceResource) => true,
            _ => false,
        });

    public Task<OpenApiCredentialCreated> CreateAsync(string name, string targetType, DateTimeOffset? expiresAt, CancellationToken ct = default) => throw new NotSupportedException();
    public Task<IReadOnlyList<OpenApiCredentialSummary>> GetAllAsync(CancellationToken ct = default) => throw new NotSupportedException();
    public Task<OpenApiCredentialSummary?> UpdateAsync(Guid id, string name, DateTimeOffset? expiresAt, bool isActive, CancellationToken ct = default) => throw new NotSupportedException();
    public Task<bool> RevokeAsync(Guid id, CancellationToken ct = default) => throw new NotSupportedException();
}

public static class OpenApiDirectoryFixtures
{
    public const int MatchingActiveCount = 103;
    public const int ActiveCount = 105;

    public static DateTimeOffset CreatedAt { get; } = new(2026, 1, 2, 3, 4, 5, TimeSpan.Zero);
    public static ClientDto[] Clients { get; } = CreateClients();
    public static ApiResourceDto[] Resources { get; } = CreateResources();
    public static HashSet<Guid> InactiveIds { get; } = Clients
        .Where(item => !item.IsActive)
        .Select(item => item.Id)
        .Concat(Resources.Where(item => !item.IsActive).Select(item => item.Id))
        .ToHashSet();

    public static HashSet<Guid> ExpectedActiveIds(string path) => path switch
    {
        "/openapi/v1/applications" => Clients
            .Where(item => item.IsActive)
            .OrderByDescending(item => item.CreatedAt)
            .ThenBy(item => item.Id)
            .Select(item => item.Id)
            .ToHashSet(),
        "/openapi/v1/service-resources" => Resources
            .Where(item => item.IsActive)
            .OrderByDescending(item => item.CreatedAt)
            .ThenBy(item => item.Id)
            .Select(item => item.Id)
            .ToHashSet(),
        _ => throw new ArgumentOutOfRangeException(nameof(path), path, "Unknown Open API directory path."),
    };

    private static ClientDto[] CreateClients()
    {
        var clients = Enumerable.Range(1, MatchingActiveCount)
            .Select(index => CreateClient(index, $"permission-center-{index:D3}", $"Permission Center {index:D3}", true))
            .ToList();

        clients.Add(CreateClient(104, "other-application-104", "Other Application 104", true));
        clients.Add(CreateClient(105, "other-application-105", "Other Application 105", true));
        clients.Add(CreateClient(106, "permission-center-inactive-106", "Permission Center Inactive 106", false));
        clients.Add(CreateClient(107, "permission-center-inactive-107", "Permission Center Inactive 107", false));
        clients.Add(CreateClient(108, "permission-center-inactive-108", "Permission Center Inactive 108", false));
        return [.. clients];
    }

    private static ApiResourceDto[] CreateResources()
    {
        var resources = Enumerable.Range(1, MatchingActiveCount)
            .Select(index => CreateResource(index, $"permission-center-{index:D3}", $"Permission Center {index:D3}", true))
            .ToList();

        resources.Add(CreateResource(104, "other-service-resource-104", "Other Service Resource 104", true));
        resources.Add(CreateResource(105, "other-service-resource-105", "Other Service Resource 105", true));
        resources.Add(CreateResource(106, "permission-center-inactive-106", "Permission Center Inactive 106", false));
        resources.Add(CreateResource(107, "permission-center-inactive-107", "Permission Center Inactive 107", false));
        resources.Add(CreateResource(108, "permission-center-inactive-108", "Permission Center Inactive 108", false));
        return [.. resources];
    }

    private static ClientDto CreateClient(int sequence, string clientId, string clientName, bool isActive) =>
        new(
            CreateId(sequence),
            clientId,
            [],
            OAuthClientAuthenticationMethods.ClientSecretBasic,
            null,
            null,
            clientName,
            $"Directory fixture {sequence}",
            ["https://internal.example/callback"],
            [],
            ["sensitive:scope"],
            [OAuthGrantTypes.ClientCredentials],
            false,
            isActive,
            CreatedAt);

    private static ApiResourceDto CreateResource(int sequence, string name, string displayName, bool isActive) =>
        new(
            CreateId(sequence + 1000),
            name,
            displayName,
            name,
            $"Directory fixture {sequence}",
            isActive,
            CreatedAt);

    private static Guid CreateId(int sequence) =>
        Guid.Parse($"00000000-0000-0000-0000-{sequence:D12}");
}

public sealed class TestOpenApiClientService : IClientService
{
    public Task<List<ClientDto>> GetAllAsync(string? keyword = null, bool? isActive = null, CancellationToken ct = default) =>
        Task.FromResult(Filter(keyword, isActive).ToList());

    public Task<OAuthClient> RegisterClientAsync(string clientId, string clientName, string? description = null, IEnumerable<string>? redirectUris = null, IEnumerable<string>? postLogoutRedirectUris = null, IEnumerable<string>? allowedScopes = null, IEnumerable<string>? allowedGrantTypes = null, bool requirePkce = true, string tokenEndpointAuthMethod = OAuthClientAuthenticationMethods.ClientSecretBasic, IEnumerable<OAuthClientSecret>? clientSecrets = null, CancellationToken ct = default) => throw new NotSupportedException();
    public Task<OAuthClient?> ValidateClientAsync(string clientId, string rawClientSecret, CancellationToken ct = default) => throw new NotSupportedException();
    public Task<ClientValidationResult> ValidateClientForAuthorizationAsync(string clientId, string redirectUri, string grantType, string? codeChallenge = null, string? codeChallengeMethod = null, CancellationToken ct = default) => throw new NotSupportedException();
    public Task<ClientValidationResult> ValidateClientRedirectUriAsync(string clientId, string redirectUri, CancellationToken ct = default) => throw new NotSupportedException();
    public Task<ClientAuthenticationResult> AuthenticateClientAsync(string clientId, string? rawClientSecret, bool requireSecret, CancellationToken ct = default) => throw new NotSupportedException();
    public Task<ClientAuthenticationResult> AuthenticateClientAsync(ClientAuthenticationInput input, bool requireClientAuthentication, CancellationToken ct = default) => throw new NotSupportedException();
    public Task<ClientAuthenticationResult> AuthenticateClientForPostLogoutAsync(string clientId, string? postLogoutRedirectUri, CancellationToken ct = default) => throw new NotSupportedException();
    public Task<ScopeValidationResult> ValidateScopesAsync(string clientId, string scope, bool allowIdentityScopes, CancellationToken ct = default) => throw new NotSupportedException();
    public Task<PagedResult<ClientDto>> GetPagedAsync(
        string? keyword = null,
        bool? isActive = null,
        int page = 1,
        int pageSize = 10,
        CancellationToken ct = default)
    {
        var filtered = Filter(keyword, isActive);
        var items = filtered
            .OrderByDescending(item => item.CreatedAt)
            .ThenBy(item => item.Id)
            .Skip((int)Math.Clamp(((long)page - 1) * pageSize, 0, int.MaxValue))
            .Take(pageSize)
            .ToList();
        return Task.FromResult(new PagedResult<ClientDto>(items, filtered.Count, page, pageSize));
    }

    public Task<ClientDto?> GetByIdAsync(Guid id, CancellationToken ct = default) => throw new NotSupportedException();
    public Task<ClientMutationResultDto> CreateAsync(CreateClientRequest request, CancellationToken ct = default) => throw new NotSupportedException();
    public Task<ClientDto> UpdateAsync(Guid id, UpdateClientRequest request, CancellationToken ct = default) => throw new NotSupportedException();
    public Task<ClientMutationResultDto> GenerateCredentialAsync(Guid id, GenerateClientCredentialRequest request, CancellationToken ct = default) => throw new NotSupportedException();
    public Task<ClientMutationResultDto> ResetCredentialAsync(Guid id, GenerateClientCredentialRequest request, CancellationToken ct = default) => throw new NotSupportedException();
    public Task DeleteAsync(Guid id, CancellationToken ct = default) => throw new NotSupportedException();

    private static List<ClientDto> Filter(string? keyword, bool? isActive)
    {
        IEnumerable<ClientDto> query = OpenApiDirectoryFixtures.Clients;
        if (!string.IsNullOrWhiteSpace(keyword))
        {
            var normalizedKeyword = keyword.Trim();
            query = query.Where(item =>
                item.ClientId.Contains(normalizedKeyword, StringComparison.OrdinalIgnoreCase)
                || item.ClientName.Contains(normalizedKeyword, StringComparison.OrdinalIgnoreCase));
        }

        if (isActive.HasValue)
        {
            query = query.Where(item => item.IsActive == isActive.Value);
        }

        return query.ToList();
    }
}

public sealed class TestOpenApiResourceService : IApiResourceService
{
    public Task<List<ApiResourceDto>> GetAllAsync(string? keyword = null, bool? isActive = null, CancellationToken ct = default) =>
        Task.FromResult(Filter(keyword, isActive).ToList());

    public Task<PagedResult<ApiResourceDto>> GetPagedAsync(
        string? keyword = null,
        bool? isActive = null,
        int page = 1,
        int pageSize = 10,
        CancellationToken ct = default)
    {
        var filtered = Filter(keyword, isActive);
        var items = filtered
            .OrderByDescending(item => item.CreatedAt)
            .ThenBy(item => item.Id)
            .Skip((int)Math.Clamp(((long)page - 1) * pageSize, 0, int.MaxValue))
            .Take(pageSize)
            .ToList();
        return Task.FromResult(new PagedResult<ApiResourceDto>(items, filtered.Count, page, pageSize));
    }

    public Task<ApiResourceDto?> GetByIdAsync(Guid id, CancellationToken ct = default) => throw new NotSupportedException();
    public Task<ApiResource> RegisterAsync(string name, string displayName, string audience, string? description = null, CancellationToken ct = default) => throw new NotSupportedException();
    public Task<ApiResourceDto> CreateAsync(CreateApiResourceRequest request, CancellationToken ct = default) => throw new NotSupportedException();
    public Task<ApiResourceDto> UpdateAsync(Guid id, UpdateApiResourceRequest request, CancellationToken ct = default) => throw new NotSupportedException();
    public Task<ApiResourceDto> UpdateStatusAsync(Guid id, bool isActive, CancellationToken ct = default) => throw new NotSupportedException();
    public Task DeleteAsync(Guid id, CancellationToken ct = default) => throw new NotSupportedException();
    public Task AssignToClientAsync(Guid clientId, Guid apiResourceId, CancellationToken ct = default) => throw new NotSupportedException();
    public Task RevokeFromClientAsync(Guid clientId, Guid apiResourceId, CancellationToken ct = default) => throw new NotSupportedException();
    public Task<IReadOnlyList<ApiResource>> GetClientResourcesAsync(Guid clientId, CancellationToken ct = default) => throw new NotSupportedException();
    public Task<IReadOnlyList<ApiResource>> GetAllActiveResourcesAsync(CancellationToken ct = default) => throw new NotSupportedException();

    private static List<ApiResourceDto> Filter(string? keyword, bool? isActive)
    {
        IEnumerable<ApiResourceDto> query = OpenApiDirectoryFixtures.Resources;
        if (!string.IsNullOrWhiteSpace(keyword))
        {
            var normalizedKeyword = keyword.Trim();
            query = query.Where(item =>
                item.Name.Contains(normalizedKeyword, StringComparison.OrdinalIgnoreCase)
                || item.DisplayName.Contains(normalizedKeyword, StringComparison.OrdinalIgnoreCase)
                || item.Audience.Contains(normalizedKeyword, StringComparison.OrdinalIgnoreCase));
        }

        if (isActive.HasValue)
        {
            query = query.Where(item => item.IsActive == isActive.Value);
        }

        return query.ToList();
    }
}
