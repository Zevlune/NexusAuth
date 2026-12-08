using System.IdentityModel.Tokens.Jwt;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using NexusAuth.Application.Clients;
using NexusAuth.Application.Services.Tokens;
using NexusAuth.Domain.AggregateRoots.ApiResources;
using NexusAuth.Domain.AggregateRoots.OAuthClients;
using NexusAuth.Domain.Entities;
using NexusAuth.Domain.Repositories;
using NexusAuth.Host.Controllers;
using NexusAuth.Shared.OAuth;
using Xunit;

namespace NexusAuth.Host.IntegrationTests;

public sealed class TokenRevocationStorageFailureTests
{
    private const string ClientId = "revocation-client";

    [Fact]
    public async Task Unreadable_token_is_ignored_without_touching_storage()
    {
        using var harness = new RevocationHarness
        {
            BlacklistReadFailure = new IOException("storage unavailable"),
            BlacklistWriteFailure = new IOException("storage unavailable"),
        };

        await harness.Service.RevokeAccessTokenAsync("not-a-jwt", ClientId);

        Assert.Equal(0, harness.BlacklistReads);
        Assert.Equal(0, harness.BlacklistWrites);
    }

    [Fact]
    public async Task Token_for_another_client_is_ignored_without_touching_storage()
    {
        using var harness = new RevocationHarness
        {
            BlacklistReadFailure = new IOException("storage unavailable"),
        };
        var token = await harness.IssueAccessTokenAsync();

        await harness.Service.RevokeAccessTokenAsync(token, "different-client");

        Assert.Equal(0, harness.BlacklistReads);
        Assert.Equal(0, harness.BlacklistWrites);
    }

    [Fact]
    public async Task Blacklist_read_failure_is_observable_and_retryable()
    {
        var storageFailure = new IOException("read failed");
        using var harness = new RevocationHarness
        {
            BlacklistReadFailure = storageFailure,
        };
        var token = await harness.IssueAccessTokenAsync();

        var exception = await Assert.ThrowsAsync<TokenRevocationStorageException>(
            () => harness.Service.RevokeAccessTokenAsync(token, ClientId));

        Assert.True(exception.IsRetryable);
        Assert.Equal("read", exception.Operation);
        Assert.Same(storageFailure, exception.InnerException);
        Assert.Equal(0, harness.BlacklistWrites);
    }

    [Fact]
    public async Task Blacklist_write_failure_is_observable_and_retryable()
    {
        var storageFailure = new IOException("write failed");
        using var harness = new RevocationHarness
        {
            BlacklistWriteFailure = storageFailure,
        };
        var token = await harness.IssueAccessTokenAsync();

        var exception = await Assert.ThrowsAsync<TokenRevocationStorageException>(
            () => harness.Service.RevokeAccessTokenAsync(token, ClientId));

        Assert.True(exception.IsRetryable);
        Assert.Equal("write", exception.Operation);
        Assert.Same(storageFailure, exception.InnerException);
        Assert.False(harness.IsBlacklisted(TokenIdentifier(token)));
    }

    [Fact]
    public async Task Repeated_revocation_is_idempotent()
    {
        using var harness = new RevocationHarness();
        var token = await harness.IssueAccessTokenAsync();

        await harness.Service.RevokeAccessTokenAsync(token, ClientId);
        await harness.Service.RevokeAccessTokenAsync(token, ClientId);

        Assert.True(harness.IsBlacklisted(TokenIdentifier(token)));
        Assert.Equal(1, harness.BlacklistWrites);
    }

    [Fact]
    public async Task Concurrent_insert_conflict_is_treated_as_success()
    {
        using var harness = new RevocationHarness
        {
            ForceTryAddConflict = true,
        };
        var token = await harness.IssueAccessTokenAsync();

        await harness.Service.RevokeAccessTokenAsync(token, ClientId);

        Assert.Equal(1, harness.BlacklistReads);
        Assert.Equal(1, harness.BlacklistWrites);
    }

    [Fact]
    public async Task Revocation_endpoint_does_not_return_success_when_storage_write_fails()
    {
        using var harness = new RevocationHarness
        {
            BlacklistWriteFailure = new IOException("database unavailable"),
        };
        var token = await harness.IssueAccessTokenAsync();
        var controller = CreateController(harness);

        var result = await controller.Revoke(
            clientId: ClientId,
            clientSecret: "secret",
            clientAssertionType: null,
            clientAssertion: null,
            token: token,
            tokenTypeHint: "access_token",
            ct: CancellationToken.None);

        var response = Assert.IsType<ObjectResult>(result);
        Assert.Equal(StatusCodes.Status503ServiceUnavailable, response.StatusCode);
        Assert.Equal("1", controller.Response.Headers.RetryAfter.ToString());
        Assert.Equal(
            "temporarily_unavailable",
            JsonSerializer.SerializeToElement(response.Value).GetProperty("error").GetString());
    }

    private static OpenIdController CreateController(RevocationHarness harness)
    {
        var client = OAuthClient.Create(
            ClientId,
            "Revocation client",
            allowedGrantTypes: [OAuthGrantTypes.AuthorizationCode]);
        var clientService = HardeningProxy.Create<IClientService>((method, _) =>
            method.Name == nameof(IClientService.AuthenticateClientAsync)
                ? ClientAuthenticationResult.Success(client)
                : null);
        var controller = new OpenIdController(
            harness.SigningCredentialsProvider,
            idTokenHintValidator: null!,
            harness.Service,
            userService: null!,
            clientService,
            deviceAuthorizationService: null!,
            sessionService: null!,
            antiforgery: null!,
            Options.Create(new JwtOptions { Issuer = RevocationHarness.Issuer }),
            TestAccessTokenGrantStateValidator.Active())
        {
            ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() },
        };
        return controller;
    }

    private static string TokenIdentifier(string token) =>
        new JwtSecurityTokenHandler().ReadJwtToken(token).Id;

    private sealed class RevocationHarness : IDisposable
    {
        public const string Issuer = "https://revocation.example.test";

        private readonly Dictionary<string, TokenBlacklistEntry> blacklist = new(StringComparer.Ordinal);
        private readonly RSA rsa = RSA.Create(2048);

        public RevocationHarness()
        {
            var signingKey = new RsaSecurityKey(rsa) { KeyId = "revocation-storage-test" };
            SigningCredentialsProvider = new HardeningSigningCredentialsProvider(signingKey);
            var blacklistRepository = HardeningProxy.Create<ITokenBlacklistRepository>((method, args) =>
            {
                switch (method.Name)
                {
                    case nameof(ITokenBlacklistRepository.FindByJtiAsync):
                        BlacklistReads++;
                        if (BlacklistReadFailure is not null)
                            throw BlacklistReadFailure;
                        return blacklist.GetValueOrDefault((string)args![0]!);
                    case nameof(ITokenBlacklistRepository.TryAddAsync):
                        BlacklistWrites++;
                        if (BlacklistWriteFailure is not null)
                            throw BlacklistWriteFailure;
                        if (ForceTryAddConflict)
                            return false;
                        var entry = (TokenBlacklistEntry)args![0]!;
                        return blacklist.TryAdd(entry.Jti, entry);
                    case nameof(ITokenBlacklistRepository.AddAsync):
                        BlacklistWrites++;
                        if (BlacklistWriteFailure is not null)
                            throw BlacklistWriteFailure;
                        var added = (TokenBlacklistEntry)args![0]!;
                        blacklist[added.Jti] = added;
                        return null;
                    case nameof(ITokenBlacklistRepository.ExistsActiveAsync):
                        return blacklist.TryGetValue((string)args![0]!, out var existing)
                            && existing.ExpiresAt > (DateTimeOffset)args[1]!;
                    default:
                        return null;
                }
            });
            var refreshTokens = HardeningProxy.Create<IRefreshTokenRepository>((_, _) => null);
            var users = HardeningProxy.Create<IUserRepository>((_, _) => null);
            var resources = HardeningProxy.Create<IApiResourceRepository>((method, _) =>
                method.Name == nameof(IApiResourceRepository.FindByAudiencesAsync)
                    ? Array.Empty<ApiResource>()
                    : null);
            var clients = HardeningProxy.Create<IClientService>((_, _) => null);

            Service = new TokenService(
                refreshTokens,
                blacklistRepository,
                users,
                resources,
                clients,
                Options.Create(new JwtOptions
                {
                    Issuer = Issuer,
                    DefaultAudience = "revocation.api",
                    AccessTokenLifetimeMinutes = 60,
                    RefreshTokenLifetimeMinutes = 60,
                }),
                SigningCredentialsProvider,
                Microsoft.Extensions.Logging.Abstractions.NullLogger<TokenService>.Instance);
        }

        public Exception? BlacklistReadFailure { get; init; }

        public Exception? BlacklistWriteFailure { get; init; }

        public bool ForceTryAddConflict { get; init; }

        public int BlacklistReads { get; private set; }

        public int BlacklistWrites { get; private set; }

        public HardeningSigningCredentialsProvider SigningCredentialsProvider { get; }

        public TokenService Service { get; }

        public Task<string> IssueAccessTokenAsync() =>
            Service.IssueAccessTokenAsync(ClientId, OidcScopes.OpenId);

        public bool IsBlacklisted(string jti) => blacklist.ContainsKey(jti);

        public void Dispose() => rsa.Dispose();
    }
}
