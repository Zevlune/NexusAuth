using System.Globalization;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using NexusAuth.Application.Services.Tokens;
using NexusAuth.Domain.AggregateRoots.ApiResources;
using NexusAuth.Domain.AggregateRoots.OAuthClients;
using NexusAuth.Domain.Repositories;
using NexusAuth.Shared.OAuth;
using Xunit;

namespace NexusAuth.Workbench.Api.IntegrationTests;

public sealed class AccessTokenGrantStateValidatorTests
{
    [Fact]
    public async Task Current_active_client_resource_and_assignment_are_accepted()
    {
        var harness = new Harness();

        Assert.True(await harness.ValidateAsync());
    }

    [Fact]
    public async Task Disabled_client_or_resource_is_rejected()
    {
        var clientHarness = new Harness();
        clientHarness.Client.Update(isActive: false);
        var resourceHarness = new Harness();
        resourceHarness.Resource.Update(isActive: false);

        Assert.False(await clientHarness.ValidateAsync());
        Assert.False(await resourceHarness.ValidateAsync());
    }

    [Fact]
    public async Task Reenabled_client_does_not_revive_an_older_access_token()
    {
        var harness = new Harness();
        var oldIssuedAt = DateTimeOffset.UtcNow.AddMinutes(-1);
        harness.Client.Update(isActive: false);
        var cutoff = harness.Client.AccessTokensInvalidBefore!.Value;
        harness.Client.Update(isActive: true);

        Assert.False(await harness.ValidateAsync(oldIssuedAt));
        Assert.True(await harness.ValidateAsync(cutoff.AddSeconds(1)));
    }

    [Fact]
    public async Task Reenabled_resource_does_not_revive_an_older_access_token()
    {
        var harness = new Harness();
        var oldIssuedAt = DateTimeOffset.UtcNow.AddMinutes(-1);
        harness.Resource.Update(isActive: false);
        var cutoff = harness.Resource.AccessTokensInvalidBefore!.Value;
        harness.Resource.Update(isActive: true);

        Assert.False(await harness.ValidateAsync(oldIssuedAt));
        Assert.True(await harness.ValidateAsync(cutoff.AddSeconds(1)));
    }

    [Fact]
    public async Task Recreated_client_with_the_same_client_id_does_not_revive_an_older_access_token()
    {
        var harness = new Harness();
        var oldIssuedAt = DateTimeOffset.UtcNow.AddMinutes(-1);
        harness.RecreateClient();
        var sameSecond = DateTimeOffset.FromUnixTimeSeconds(harness.Client.CreatedAt.ToUnixTimeSeconds());

        Assert.False(await harness.ValidateAsync(oldIssuedAt));
        Assert.False(await harness.ValidateAsync(sameSecond));
        Assert.True(await harness.ValidateAsync(harness.Client.CreatedAt.AddSeconds(1)));
    }

    [Fact]
    public async Task Recreated_resource_with_the_same_audience_does_not_revive_an_older_access_token()
    {
        var harness = new Harness();
        var oldIssuedAt = DateTimeOffset.UtcNow.AddMinutes(-1);
        harness.RecreateResource();
        var sameSecond = DateTimeOffset.FromUnixTimeSeconds(harness.Resource.CreatedAt.ToUnixTimeSeconds());

        Assert.False(await harness.ValidateAsync(oldIssuedAt));
        Assert.False(await harness.ValidateAsync(sameSecond));
        Assert.True(await harness.ValidateAsync(harness.Resource.CreatedAt.AddSeconds(1)));
    }

    [Fact]
    public async Task Removed_then_restored_scope_does_not_revive_an_older_access_token()
    {
        var harness = new Harness();
        var oldIssuedAt = DateTimeOffset.UtcNow.AddMinutes(-1);

        harness.Client.Update(allowedScopes: [OidcScopes.OpenId, OidcScopes.OfflineAccess]);
        var cutoff = harness.Client.AccessTokensInvalidBefore!.Value;
        harness.Client.Update(allowedScopes: [OidcScopes.OpenId, OidcScopes.OfflineAccess, harness.Resource.Audience]);

        Assert.False(await harness.ValidateAsync(oldIssuedAt));
        Assert.True(await harness.ValidateAsync(cutoff.AddSeconds(1)));
    }

    [Fact]
    public async Task Restoration_cutoff_rejects_token_issued_during_uncommitted_revocation_window()
    {
        var clientHarness = new Harness();
        var eventTime = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds())
            .AddMilliseconds(100);
        clientHarness.Client.InvalidateAccessTokens(eventTime);
        var staleConcurrentIssue = eventTime.AddMilliseconds(1);
        clientHarness.Client.InvalidateAccessTokens(eventTime.AddMilliseconds(2));
        clientHarness.Client.Update(isActive: true);

        var resourceHarness = new Harness();
        resourceHarness.Resource.InvalidateAccessTokens(eventTime);
        resourceHarness.Resource.InvalidateAccessTokens(eventTime.AddMilliseconds(2));
        resourceHarness.Resource.Update(isActive: true);

        Assert.False(await clientHarness.ValidateAsync(staleConcurrentIssue));
        Assert.False(await resourceHarness.ValidateAsync(staleConcurrentIssue));
    }

    [Fact]
    public async Task Removed_assignment_and_scope_rejects_existing_token()
    {
        var harness = new Harness();
        harness.Associated = false;
        harness.Client.Update(allowedScopes: [OidcScopes.OpenId, OidcScopes.OfflineAccess]);

        Assert.False(await harness.ValidateAsync());
    }

    [Fact]
    public async Task Missing_or_malformed_iat_and_invalid_audience_are_rejected()
    {
        var harness = new Harness();

        Assert.False(await harness.ValidateAsync(includeIssuedAt: false));
        Assert.False(await harness.ValidateAsync(issuedAt: null, malformedIssuedAt: true));
        Assert.False(await harness.ValidateAsync(audience: "other.api"));
        Assert.False(await harness.ValidateAsync(malformedMicroseconds: true));
        Assert.False(await harness.ValidateAsync(mismatchMicroseconds: true));
    }

    [Fact]
    public async Task Microsecond_issue_time_allows_new_same_second_token_and_legacy_token_stays_conservative()
    {
        var harness = new Harness();
        var createdInSameSecond = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds())
            .AddMilliseconds(200);
        harness.SetCreatedAt(createdInSameSecond);
        var issuedAfterCreation = createdInSameSecond.AddMilliseconds(100);

        Assert.True(await harness.ValidateAsync(issuedAfterCreation));
        Assert.False(await harness.ValidateAsync(issuedAfterCreation, includeMicroseconds: false));
    }

    private sealed class Harness
    {
        public Harness()
        {
            Client = OAuthClient.Create(
                "workbench-client",
                "Workbench",
                allowedScopes: [OidcScopes.OpenId, OidcScopes.OfflineAccess, "workbench.api"]);
            Resource = ApiResource.Create("workbench", "Workbench", "workbench.api");

            var clients = RecordingDispatchProxy.Create<IOAuthClientRepository>((method, _) =>
                method.Name == nameof(IOAuthClientRepository.FindByClientIdAsync) ? Client : null);
            var resources = RecordingDispatchProxy.Create<IApiResourceRepository>((method, _) =>
                method.Name == nameof(IApiResourceRepository.FindByAudiencesAsync)
                    ? (IReadOnlyList<ApiResource>)[Resource]
                    : null);
            var associations = RecordingDispatchProxy.Create<IClientApiResourceRepository>((method, _) =>
                method.Name == nameof(IClientApiResourceRepository.GetResourcesByClientIdAsync)
                    ? (Associated ? (IReadOnlyList<ApiResource>)[Resource] : (IReadOnlyList<ApiResource>)[])
                    : null);

            Validator = new AccessTokenGrantStateValidator(clients, resources, associations);
        }

        public OAuthClient Client { get; private set; }

        public ApiResource Resource { get; private set; }

        public bool Associated { get; set; } = true;

        public AccessTokenGrantStateValidator Validator { get; }

        public void RecreateClient()
        {
            Client = OAuthClient.Create(
                "workbench-client",
                "Workbench replacement",
                allowedScopes: [OidcScopes.OpenId, OidcScopes.OfflineAccess, Resource.Audience]);
        }

        public void RecreateResource()
        {
            Resource = ApiResource.Create("workbench-replacement", "Workbench replacement", "workbench.api");
        }

        public void SetCreatedAt(DateTimeOffset value)
        {
            typeof(OAuthClient).GetProperty(nameof(OAuthClient.CreatedAt))!.SetValue(Client, value);
            typeof(ApiResource).GetProperty(nameof(ApiResource.CreatedAt))!.SetValue(Resource, value);
        }

        public Task<bool> ValidateAsync(
            DateTimeOffset? issuedAt = null,
            bool includeIssuedAt = true,
            bool malformedIssuedAt = false,
            bool includeMicroseconds = true,
            bool malformedMicroseconds = false,
            bool mismatchMicroseconds = false,
            string audience = "workbench.api")
        {
            var claims = new List<Claim>
            {
                new(JwtRegisteredClaimNames.Sub, Guid.NewGuid().ToString()),
                new("client_id", Client.ClientId),
                new("scope", $"{OidcScopes.OpenId} {OidcScopes.OfflineAccess} {Resource.Audience}"),
                new(JwtRegisteredClaimNames.Aud, audience),
            };
            if (includeIssuedAt)
            {
                var effectiveIssuedAt = issuedAt
                    ?? (Client.CreatedAt > Resource.CreatedAt ? Client.CreatedAt : Resource.CreatedAt)
                    .AddSeconds(1);
                claims.Add(new Claim(
                    JwtRegisteredClaimNames.Iat,
                    malformedIssuedAt
                        ? "not-a-number"
                        : effectiveIssuedAt.ToUnixTimeSeconds().ToString(
                            CultureInfo.InvariantCulture),
                    ClaimValueTypes.Integer64));
                if (includeMicroseconds)
                {
                    var microseconds =
                        (effectiveIssuedAt.UtcTicks - DateTimeOffset.UnixEpoch.UtcTicks) / 10;
                    if (mismatchMicroseconds)
                        microseconds += 1_000_000;
                    claims.Add(new Claim(
                        AccessTokenGrantStateValidator.IssuedAtMicrosecondsClaim,
                        malformedMicroseconds
                            ? "not-a-number"
                            : microseconds.ToString(CultureInfo.InvariantCulture),
                        ClaimValueTypes.Integer64));
                }
            }

            return Validator.IsActiveAsync(new ClaimsPrincipal(new ClaimsIdentity(claims, "test")));
        }
    }
}
