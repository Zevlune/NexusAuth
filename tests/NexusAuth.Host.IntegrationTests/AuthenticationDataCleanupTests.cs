using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Options;
using NexusAuth.Application.Clients;
using NexusAuth.Application.Services.DataRetention;
using NexusAuth.Application.Services.DeviceAuthorization;
using NexusAuth.Application.Services.Tokens;
using NexusAuth.Domain.AggregateRoots.OAuthClients;
using NexusAuth.Domain.Repositories;
using NexusAuth.Shared.OAuth;
using Xunit;

namespace NexusAuth.Host.IntegrationTests;

public sealed class AuthenticationDataCleanupTests
{
    [Theory]
    [InlineData("0")]
    [InlineData("-1")]
    public void Expired_data_retention_below_one_day_is_rejected_at_startup(string days)
    {
        // client_assertion replay protection relies on the jti row outliving the
        // assertion's clock skew; a zero-day retention could delete it inside that window.
        using var baseFactory = new SyntheticHostWebApplicationFactory();
        using var factory = baseFactory.WithWebHostBuilder(builder => builder
            .UseEnvironment("Development")
            .UseTestSetting("DataRetention:ExpiredDataRetentionDays", days));

        var exception = Assert.ThrowsAny<Exception>(() => factory.Services);
        Assert.Contains("ExpiredDataRetentionDays must be between 1 and 3650", exception.ToString());
    }

    [Fact]
    public async Task Cleanup_service_applies_configured_retention_and_batch_limits()
    {
        var now = new DateTimeOffset(2026, 10, 29, 12, 0, 0, TimeSpan.Zero);
        var expected = new AuthenticationDataCleanupResult(1, 2, 3, 4, 5, 6, 7);
        DateTimeOffset? expiredAtOrBefore = null;
        DateTimeOffset? loginAuditOccurredAtOrBefore = null;
        int? batchSize = null;
        int? maxBatches = null;
        var repository = HardeningProxy.Create<IAuthenticationDataCleanupRepository>((method, args) =>
        {
            if (method.Name != nameof(IAuthenticationDataCleanupRepository.CleanupAsync))
                return null;

            Assert.Equal(now, (DateTimeOffset)args![0]!);
            expiredAtOrBefore = (DateTimeOffset)args[1]!;
            loginAuditOccurredAtOrBefore = (DateTimeOffset)args[2]!;
            batchSize = (int)args[3]!;
            maxBatches = (int)args[4]!;
            return expected;
        });
        var service = new AuthenticationDataCleanupService(
            repository,
            Options.Create(new AuthenticationDataRetentionOptions
            {
                ExpiredDataRetentionDays = 7,
                LoginAuditRetentionDays = 180,
                CleanupBatchSize = 250,
                MaxBatchesPerTypePerSweep = 4,
            }),
            new FixedTimeProvider(now));

        var result = await service.CleanupAsync();

        Assert.Same(expected, result);
        Assert.Equal(now.AddDays(-7), expiredAtOrBefore);
        Assert.Equal(now.AddDays(-180), loginAuditOccurredAtOrBefore);
        Assert.Equal(250, batchSize);
        Assert.Equal(4, maxBatches);
    }

    [Fact]
    public async Task Device_authorization_start_regenerates_a_user_code_after_a_unique_conflict()
    {
        var attempts = 0;
        var service = CreateDeviceAuthorizationService(() =>
        {
            attempts++;
            return attempts >= 3;
        });

        var result = await service.StartAsync(DeviceAuthentication(), OidcScopes.OpenId);

        Assert.True(result.IsSuccess);
        Assert.Equal(3, attempts);
        Assert.False(string.IsNullOrWhiteSpace(result.UserCode));
    }

    [Fact]
    public async Task Device_authorization_start_returns_a_protocol_error_after_exhausting_retries()
    {
        var attempts = 0;
        var service = CreateDeviceAuthorizationService(() =>
        {
            attempts++;
            return false;
        });

        var result = await service.StartAsync(DeviceAuthentication(), OidcScopes.OpenId);

        Assert.False(result.IsSuccess);
        Assert.Equal("temporarily_unavailable", result.ErrorCode);
        Assert.Equal(5, attempts);
    }

    private static DeviceAuthorizationService CreateDeviceAuthorizationService(Func<bool> tryAdd)
    {
        var client = OAuthClient.Create(
            "device-client",
            "Device client",
            allowedScopes: [OidcScopes.OpenId],
            allowedGrantTypes: [OAuthGrantTypes.DeviceCode],
            tokenEndpointAuthMethod: OAuthClientAuthenticationMethods.ClientSecretPost,
            clientSecrets:
            [
                NexusAuth.Domain.Entities.OAuthClientSecret.CreateSharedSecret(Guid.NewGuid(), "device-secret"),
            ]);
        var clients = HardeningProxy.Create<IClientService>((method, args) => method.Name switch
        {
            nameof(IClientService.AuthenticateClientAsync) => ClientAuthenticationResult.Success(client),
            nameof(IClientService.ValidateScopesAsync) => ScopeValidationResult.Success((string)args![1]!),
            _ => null,
        });
        var devices = HardeningProxy.Create<IDeviceAuthorizationRepository>((method, _) =>
            method.Name == nameof(IDeviceAuthorizationRepository.TryAddAsync) ? tryAdd() : null);

        return new DeviceAuthorizationService(
            clients,
            devices,
            HardeningProxy.Create<IUserRepository>((_, _) => null),
            new TestSecurityPolicy().Service,
            Options.Create(new JwtOptions
            {
                DeviceCodeLifetimeMinutes = 15,
            }));
    }

    private static ClientAuthenticationInput DeviceAuthentication() => new(
        "device-client",
        ClientSecret: null,
        ClientAssertionType: null,
        ClientAssertion: null);

    private sealed class FixedTimeProvider(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}
