using System.Collections.Concurrent;
using System.Net;
using System.Reflection;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NexusAuth.Application.Clients;
using NexusAuth.Application.Services.Authorization;
using NexusAuth.Application.Services.DeviceAuthorization;
using NexusAuth.Application.Services.ExternalIdentity;
using NexusAuth.Application.Services.Security;
using NexusAuth.Application.Services.Tokens;
using NexusAuth.Application.Users;
using NexusAuth.Domain.AggregateRoots.OAuthClients;
using NexusAuth.Domain.AggregateRoots.Users;
using NexusAuth.Domain.Entities;
using NexusAuth.Domain.Repositories;
using NexusAuth.Host.Controllers;
using NexusAuth.Host.TokenEndpoint;
using NexusAuth.Shared.DependencyInjection;
using NexusAuth.Shared.OAuth;
using Xunit;

namespace NexusAuth.Host.IntegrationTests;

public class TokenGrantStrategyTests
{
    [Fact]
    public async Task Di_resolves_all_grants_and_accepts_an_additional_strategy()
    {
        var services = Services();
        services.AddScopeKeyedServices(typeof(ExtensionTokenGrantStrategy).Assembly);
        using var provider = services.BuildServiceProvider(new ServiceProviderOptions { ValidateScopes = true });
        using var scope = provider.CreateScope();
        var grantKeys = new[]
        {
            OAuthGrantTypes.AuthorizationCode,
            OAuthGrantTypes.ClientCredentials,
            OAuthGrantTypes.RefreshToken,
            OAuthGrantTypes.DeviceCode,
            OAuthGrantTypes.WeChatMiniProgram,
        };
        foreach (var key in grantKeys)
            Assert.NotNull(scope.ServiceProvider.ResolveKeyed<ITokenGrantStrategy>(key));
        var extension = scope.ServiceProvider.ResolveKeyed<ITokenGrantStrategy>("extension");
        Assert.IsType<ExtensionTokenGrantStrategy>(extension);
        Assert.Same(extension, scope.ServiceProvider.ResolveKeyed<ITokenGrantStrategy>("extension"));
        var context = Context(new TokenRequest("extension"));
        using var cts = new CancellationTokenSource();
        var result = Assert.IsType<OkObjectResult>(await ExecuteAsync(scope.ServiceProvider, context, cts.Token));
        Assert.Equal(cts.Token, result.Value);
        AssertCacheHeaders(context);
    }

    [Theory]
    [InlineData(null, null, 400, "invalid_request")]
    [InlineData("  ", "Bearer ignored", 400, "invalid_request")]
    [InlineData("unknown", null, 400, "unsupported_grant_type")]
    [InlineData("unknown", "Bearer rejected", 401, "invalid_client")]
    [InlineData("AUTHORIZATION_CODE", null, 400, "unsupported_grant_type")]
    public async Task Missing_or_unknown_grants_preserve_error_precedence(string? grant, string? authorization, int status, string error)
    {
        using var provider = Services().BuildServiceProvider();
        var context = Context(new TokenRequest(grant));
        context.HttpContext.Request.Headers.Authorization = authorization;
        var result = await ExecuteAsync(provider, context);
        AssertError(result, status, error);
        AssertCacheHeaders(context);
        Assert.Equal(status == 401 ? "Basic realm=\"NexusAuth\"" : "", context.HttpContext.Response.Headers.WWWAuthenticate.ToString());
    }

    [Theory]
    [InlineData(OAuthGrantTypes.AuthorizationCode)]
    [InlineData(OAuthGrantTypes.ClientCredentials)]
    [InlineData(OAuthGrantTypes.RefreshToken)]
    [InlineData(OAuthGrantTypes.DeviceCode)]
    public async Task Every_standard_grant_rejects_mixed_credentials_before_services_are_called(string grant)
    {
        using var provider = Services().BuildServiceProvider();
        var context = Context(new TokenRequest(grant, "client", "secret", ClientAssertionType: "jwt", ClientAssertion: "assertion"));
        AssertError(await ExecuteAsync(provider, context), 401, "invalid_client");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Client_credentials_strategy_passes_parsed_method_and_configured_endpoint_audience(bool basic)
    {
        ClientAuthenticationInput? captured = null;
        var services = Services();
        services.AddSingleton(Stub<IClientService>((method, args) =>
        {
            Assert.Equal(nameof(IClientService.AuthenticateClientAsync), method.Name);
            captured = Assert.IsType<ClientAuthenticationInput>(args![0]);
            Assert.Equal(true, args[1]);
            return Task.FromResult(ClientAuthenticationResult.Failure("invalid_client", "rejected"));
        }));
        using var provider = services.BuildServiceProvider();
        var context = Context(new TokenRequest(
            OAuthGrantTypes.ClientCredentials,
            basic ? null : "client",
            basic ? null : "secret"));
        if (basic)
            context.HttpContext.Request.Headers.Authorization = "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes("client:secret"));
        var result = await ExecuteAsync(provider, context);
        AssertError(result, 401, "invalid_client");
        Assert.NotNull(captured);
        Assert.Equal("client", captured.ClientId);
        Assert.Equal("secret", captured.ClientSecret);
        Assert.Equal(basic ? "client_secret_basic" : "client_secret_post", captured.TokenEndpointAuthMethod);
        Assert.Equal("https://issuer.example/connect/token", captured.AssertionAudience);
        Assert.Equal(
            ["https://issuer.example/connect/token", "https://issuer.example"],
            captured.GetAcceptedAssertionAudiences());
    }

    [Fact]
    public async Task Client_credentials_issuance_failure_is_reported_as_invalid_scope()
    {
        var client = OAuthClient.Create(
            "client",
            "Client",
            allowedScopes: ["orders.api"],
            allowedGrantTypes: [OAuthGrantTypes.ClientCredentials]);
        var services = Services();
        services.AddSingleton(Stub<IClientService>((method, args) => method.Name switch
        {
            nameof(IClientService.AuthenticateClientAsync) =>
                Task.FromResult(ClientAuthenticationResult.Success(client)),
            nameof(IClientService.ValidateScopesAsync) =>
                Task.FromResult(ValidateClientCredentialsScope(args)),
            _ => null,
        }));
        services.AddSingleton(Stub<ISecurityPolicyService>((method, _) =>
            method.Name == nameof(ISecurityPolicyService.CheckClient)
                ? PolicyCheckResult.Success()
                : null));
        services.AddSingleton(Stub<ITokenService>((method, _) =>
            method.Name == nameof(ITokenService.IssueAccessTokenAsync)
                ? throw new TokenIssuanceException("Requested scopes span multiple audiences.")
                : null));

        using var provider = services.BuildServiceProvider();
        var result = await ExecuteAsync(provider, Context(new TokenRequest(
            OAuthGrantTypes.ClientCredentials,
            "client",
            "secret",
            Scope: "orders.api")));

        var error = AssertError(result, 400, "invalid_scope");
        Assert.Equal("Requested scopes span multiple audiences.", error.GetProperty("error_description").GetString());

        static ScopeValidationResult ValidateClientCredentialsScope(object?[]? args)
        {
            Assert.Equal("client", args![0]);
            Assert.Equal("orders.api", args[1]);
            Assert.Equal(false, args[2]);
            return ScopeValidationResult.Success((string)args[1]!);
        }
    }

    [Fact]
    public async Task Client_credentials_server_faults_are_not_reported_as_invalid_scope()
    {
        var client = OAuthClient.Create(
            "client",
            "Client",
            allowedScopes: ["orders.api"],
            allowedGrantTypes: [OAuthGrantTypes.ClientCredentials]);
        var services = Services();
        services.AddSingleton(Stub<IClientService>((method, args) => method.Name switch
        {
            nameof(IClientService.AuthenticateClientAsync) =>
                Task.FromResult(ClientAuthenticationResult.Success(client)),
            nameof(IClientService.ValidateScopesAsync) =>
                Task.FromResult(ValidateClientCredentialsScope(args)),
            _ => null,
        }));
        services.AddSingleton(Stub<ISecurityPolicyService>((method, _) =>
            method.Name == nameof(ISecurityPolicyService.CheckClient)
                ? PolicyCheckResult.Success()
                : null));
        services.AddSingleton(Stub<ITokenService>((method, _) =>
            method.Name == nameof(ITokenService.IssueAccessTokenAsync)
                ? throw new InvalidOperationException("connection pool exhausted")
                : null));

        using var provider = services.BuildServiceProvider();
        // Internal faults propagate to the framework (500 + log) instead of leaking as invalid_scope.
        var exception = await Assert.ThrowsAsync<InvalidOperationException>(() => ExecuteAsync(provider, Context(new TokenRequest(
            OAuthGrantTypes.ClientCredentials,
            "client",
            "secret",
            Scope: "orders.api"))));
        Assert.Equal("connection pool exhausted", exception.Message);

        static ScopeValidationResult ValidateClientCredentialsScope(object?[]? args)
        {
            Assert.Equal("client", args![0]);
            Assert.Equal("orders.api", args[1]);
            Assert.Equal(false, args[2]);
            return ScopeValidationResult.Success((string)args[1]!);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Device_approval_before_reset_or_without_timestamp_is_rejected(bool missing)
    {
        var user = User.Create("device-user", "test-password", "Device User");
        var policy = new TestSecurityPolicy();
        var cutoff = DateTimeOffset.UtcNow;
        user.InvalidateTokens(cutoff);
        var issued = 0;
        var services = Services();
        services.AddSingleton(AcceptingDeviceClient());
        services.AddSingleton(Stub<IUserService>((method, args) =>
            method.Name == nameof(IUserService.FindByIdAsync) && (Guid)args![0]! == user.Id
                ? Task.FromResult<User?>(user)
                : null));
        services.AddSingleton(Stub<ISecurityPolicyService>((method, _) =>
            method.Name == nameof(ISecurityPolicyService.CheckUser) ? policy.Service.CheckUser(user) : null));
        services.AddSingleton(Stub<IDeviceAuthorizationService>((method, _) =>
            method.Name == nameof(IDeviceAuthorizationService.PollAuthenticatedAsync)
                ? Task.FromResult(DeviceAuthorizationPollResult.Success(user.Id, "client", OidcScopes.OpenId, missing ? null : cutoff.AddMinutes(-1)))
                : null));
        services.AddSingleton(Stub<ITokenService>((_, _) =>
        {
            issued++;
            return null;
        }));

        using var provider = services.BuildServiceProvider();
        var result = await ExecuteAsync(provider, Context(new TokenRequest(
            OAuthGrantTypes.DeviceCode,
            "client",
            DeviceCode: "device-code")));

        AssertError(result, 400, "invalid_grant");
        Assert.Equal(0, issued);
    }

    [Fact]
    public async Task Device_code_poll_for_policy_blocked_user_is_rejected_before_issuance()
    {
        var user = User.Create("device-user", "test-password", "Device User");
        var policy = new TestSecurityPolicy();
        policy.BlockedUsers.Add(user.Id);
        var issued = 0;
        var services = Services();
        services.AddSingleton(AcceptingDeviceClient());
        services.AddSingleton(Stub<IUserService>((method, args) =>
            method.Name == nameof(IUserService.FindByIdAsync) && (Guid)args![0]! == user.Id
                ? Task.FromResult<User?>(user)
                : null));
        services.AddSingleton(Stub<ISecurityPolicyService>((method, _) =>
            method.Name == nameof(ISecurityPolicyService.CheckUser) ? policy.Service.CheckUser(user) : null));
        services.AddSingleton(Stub<IDeviceAuthorizationService>((method, _) =>
            method.Name == nameof(IDeviceAuthorizationService.PollAuthenticatedAsync)
                ? Task.FromResult(DeviceAuthorizationPollResult.Success(user.Id, "client", OidcScopes.OpenId))
                : null));
        services.AddSingleton(Stub<ITokenService>((_, _) =>
        {
            issued++;
            return null;
        }));

        using var provider = services.BuildServiceProvider();
        var result = await ExecuteAsync(provider, Context(new TokenRequest(
            OAuthGrantTypes.DeviceCode,
            "client",
            DeviceCode: "device-code")));

        AssertError(result, 400, "invalid_grant");
        Assert.Equal(0, issued);
    }

    [Fact]
    public async Task Device_code_issuance_failure_returns_an_oauth_error()
    {
        var user = User.Create("device-user", "test-password", "Device User");
        var services = Services();
        services.AddSingleton(AcceptingDeviceClient());
        services.AddSingleton(Stub<IUserService>((method, args) =>
            method.Name == nameof(IUserService.FindByIdAsync) && (Guid)args![0]! == user.Id
                ? Task.FromResult<User?>(user)
                : null));
        services.AddSingleton(Stub<ISecurityPolicyService>((method, _) =>
            method.Name == nameof(ISecurityPolicyService.CheckUser) ? PolicyCheckResult.Success() : null));
        services.AddSingleton(Stub<IDeviceAuthorizationService>((method, _) =>
            method.Name == nameof(IDeviceAuthorizationService.PollAuthenticatedAsync)
                ? Task.FromResult(DeviceAuthorizationPollResult.Success(user.Id, "client", OidcScopes.OpenId))
                : null));
        services.AddSingleton(Stub<ITokenService>((method, _) =>
            method.Name == nameof(ITokenService.IssueAccessTokenWithMetadataAsync)
                ? throw new TokenIssuanceException("Requested scopes span multiple audiences.")
                : null));

        using var provider = services.BuildServiceProvider();
        var result = await ExecuteAsync(provider, Context(new TokenRequest(
            OAuthGrantTypes.DeviceCode,
            "client",
            DeviceCode: "device-code")));

        AssertError(result, 400, "invalid_grant");
    }

    [Fact]
    public async Task Device_client_assertion_is_consumed_before_the_exchange_transaction()
    {
        var user = User.Create("device-assertion", "test-password", "Device User");
        var transaction = new RecordingDeviceExchange(user);
        var assertionUsed = false;
        var client = OAuthClient.Create("client", "Device client", allowedGrantTypes: [OAuthGrantTypes.DeviceCode]);
        var services = Services();
        services.AddSingleton<IGrantExchangeTransaction>(transaction);
        services.AddSingleton(Stub<IClientService>((_, _) =>
        {
            Assert.False(transaction.InTransaction);
            if (assertionUsed)
                return Task.FromResult(ClientAuthenticationResult.Failure("invalid_client", "assertion replay"));
            assertionUsed = true;
            return Task.FromResult(ClientAuthenticationResult.Success(client));
        }));
        services.AddSingleton(Stub<ISecurityPolicyService>((_, _) => PolicyCheckResult.Success()));
        services.AddSingleton(Stub<IDeviceAuthorizationService>((method, _) =>
            method.Name == nameof(IDeviceAuthorizationService.PollAuthenticatedAsync)
                ? Task.FromResult(DeviceAuthorizationPollResult.Success(user.Id, "client", OidcScopes.OpenId))
                : throw new InvalidOperationException("Client was authenticated twice.")));
        services.AddSingleton(Stub<ITokenService>((_, _) => throw new TokenIssuanceException("signing failed")));
        using var provider = services.BuildServiceProvider();
        var request = new TokenRequest(OAuthGrantTypes.DeviceCode, "client", DeviceCode: "device-code");
        AssertError(await ExecuteAsync(provider, Context(request)), 400, "invalid_grant");
        AssertError(await ExecuteAsync(provider, Context(request)), 401, "invalid_client");
        Assert.Equal(1, transaction.Executions);
    }

    private sealed class RecordingDeviceExchange(User user) : IGrantExchangeTransaction
    {
        public bool InTransaction { get; private set; }
        public int Executions { get; private set; }

        public async Task<T> ExecuteAsync<T>(Func<CancellationToken, Task<(T Result, bool Commit)>> action, CancellationToken ct)
        {
            InTransaction = true;
            Executions++;
            try { return (await action(ct)).Result; }
            finally { InTransaction = false; }
        }

        public Task<User?> LockUserAsync(Guid userId, CancellationToken ct) => Task.FromResult<User?>(user);
    }

    [Fact]
    public async Task Device_code_server_faults_are_not_reported_as_invalid_grant()
    {
        var user = User.Create("device-user", "test-password", "Device User");
        var services = Services();
        services.AddSingleton(AcceptingDeviceClient());
        services.AddSingleton(Stub<IUserService>((method, args) =>
            method.Name == nameof(IUserService.FindByIdAsync) && (Guid)args![0]! == user.Id
                ? Task.FromResult<User?>(user)
                : null));
        services.AddSingleton(Stub<ISecurityPolicyService>((method, _) =>
            method.Name == nameof(ISecurityPolicyService.CheckUser) ? PolicyCheckResult.Success() : null));
        services.AddSingleton(Stub<IDeviceAuthorizationService>((method, _) =>
            method.Name == nameof(IDeviceAuthorizationService.PollAuthenticatedAsync)
                ? Task.FromResult(DeviceAuthorizationPollResult.Success(user.Id, "client", OidcScopes.OpenId))
                : null));
        services.AddSingleton(Stub<ITokenService>((method, _) =>
            method.Name == nameof(ITokenService.IssueAccessTokenWithMetadataAsync)
                ? throw new InvalidOperationException("connection pool exhausted")
                : null));

        using var provider = services.BuildServiceProvider();
        await Assert.ThrowsAsync<InvalidOperationException>(() => ExecuteAsync(provider, Context(new TokenRequest(
            OAuthGrantTypes.DeviceCode,
            "client",
            DeviceCode: "device-code"))));
    }

    [Fact]
    public async Task WeChat_issuance_failure_returns_an_oauth_error()
    {
        var user = User.Create("wechat-user", "test-password", "WeChat User");
        var client = OAuthClient.Create(
            "mini",
            "Mini",
            allowedGrantTypes: [OAuthGrantTypes.WeChatMiniProgram],
            tokenEndpointAuthMethod: OAuthClientAuthenticationMethods.None);
        var services = Services();
        services.AddSingleton(Stub<IClientService>((method, args) => method.Name switch
        {
            nameof(IClientService.AuthenticateClientAsync) => Task.FromResult(ClientAuthenticationResult.Success(client)),
            nameof(IClientService.ValidateScopesAsync) => Task.FromResult(ScopeValidationResult.Success((string)args![1]!)),
            _ => null,
        }));
        services.AddSingleton(Stub<ISecurityPolicyService>((method, _) => method.Name switch
        {
            nameof(ISecurityPolicyService.CheckClient) => PolicyCheckResult.Success(),
            nameof(ISecurityPolicyService.CheckUser) => PolicyCheckResult.Success(),
            _ => null,
        }));
        services.AddSingleton(Stub<IWeChatMiniProgramLoginService>((method, _) =>
            method.Name == nameof(IWeChatMiniProgramLoginService.AuthenticateAsync)
                ? Task.FromResult(new WeChatMiniProgramLoginResult(
                    user, DateTimeOffset.UtcNow, "wechat", "wechat", "subject", null))
                : null));
        services.AddSingleton(Stub<ITokenService>((method, _) =>
            method.Name == nameof(ITokenService.IssueAccessTokenWithMetadataAsync)
                ? throw new TokenIssuanceException("Requested scopes span multiple audiences.")
                : null));

        using var provider = services.BuildServiceProvider();
        var context = Context(new TokenRequest(
            OAuthGrantTypes.WeChatMiniProgram,
            "mini",
            Code: "code",
            Scope: OidcScopes.OpenId));
        context.HttpContext.Request.ContentType = "application/x-www-form-urlencoded";
        context.HttpContext.Request.ContentLength = 0;
        var result = await ExecuteAsync(provider, context);

        AssertError(result, 400, "invalid_grant");
    }

    [Theory]
    [InlineData("blacklisted")]
    [InlineData("disabled")]
    public async Task WeChat_concurrent_winner_policy_rejection_has_no_profile_or_token_side_effects(string winnerState)
    {
        var winner = User.Create($"winner-{Guid.NewGuid():N}", "test-password", "并发 winner");
        if (winnerState == "disabled")
            winner.UpdateScimProfile(winner.Username, winner.Nickname, isActive: false);

        var policy = new TestSecurityPolicy();
        if (winnerState == "blacklisted")
            policy.BlockedUsers.Add(winner.Id);

        using var harness = new ConcurrentWeChatGrantHarness(winner, policy);
        var results = await Task.WhenAll(
            harness.ExecuteAsync("same-code", "不应写入"),
            harness.ExecuteAsync("same-code", "不应写入"));

        Assert.All(results, result => AssertError(result, 400, "invalid_grant"));
        Assert.Equal(2, harness.GetOrCreateCalls);
        Assert.Equal(2, harness.CandidateIds.Distinct().Count());
        Assert.Equal(0, harness.UserUpdateCalls);
        Assert.Empty(harness.TokenCalls);
    }

    [Fact]
    public async Task WeChat_concurrent_legal_winner_is_shared_and_tokens_are_issued()
    {
        var winner = User.Create($"winner-{Guid.NewGuid():N}", "test-password", "并发合法用户");
        using var harness = new ConcurrentWeChatGrantHarness(winner, new TestSecurityPolicy());

        var results = await Task.WhenAll(
            harness.ExecuteAsync("same-code", winner.Nickname),
            harness.ExecuteAsync("same-code", winner.Nickname));
        var responses = results
            .Select(result => JsonSerializer.SerializeToElement(Assert.IsType<OkObjectResult>(result).Value))
            .ToArray();

        Assert.All(responses, response =>
        {
            Assert.Equal(winner.Id.ToString(), response.GetProperty("user").GetProperty("sub").GetString());
            Assert.Equal("access", response.GetProperty("access_token").GetString());
            Assert.Equal("refresh", response.GetProperty("refresh_token").GetString());
            Assert.Equal("id", response.GetProperty("id_token").GetString());
        });
        Assert.Equal(2, harness.GetOrCreateCalls);
        Assert.Equal(2, harness.CandidateIds.Distinct().Count());
        Assert.Equal(0, harness.UserUpdateCalls);
        Assert.Equal(2, harness.TokenCalls.Count(value => value == nameof(ITokenService.IssueAccessTokenWithMetadataAsync)));
        Assert.Equal(2, harness.TokenCalls.Count(value => value == nameof(ITokenService.IssueRefreshTokenAsync)));
        Assert.Equal(2, harness.TokenCalls.Count(value => value == nameof(ITokenService.IssueIdTokenAsync)));
    }

    [Theory]
    [InlineData("invalid_client", 401, "invalid_client", false)]
    [InlineData("invalid_request", 400, "invalid_request", false)]
    [InlineData("unauthorized_client", 400, "unauthorized_client", false)]
    [InlineData("access_denied", 400, "access_denied", false)]
    [InlineData("authorization_pending", 400, "authorization_pending", true)]
    [InlineData("slow_down", 400, "slow_down", true)]
    [InlineData("expired_token", 400, "expired_token", true)]
    [InlineData("unexpected", 400, "invalid_grant", false)]
    public async Task Device_poll_errors_preserve_oauth_status_and_interval(string pollError, int status, string error, bool interval)
    {
        var services = Services();
        services.AddSingleton(AcceptingDeviceClient());
        services.AddSingleton(Stub<IDeviceAuthorizationService>((method, args) =>
        {
            Assert.Equal(nameof(IDeviceAuthorizationService.PollAuthenticatedAsync), method.Name);
            Assert.Equal("device-code", args![1]);
            return Task.FromResult(DeviceAuthorizationPollResult.Failure(pollError, "poll failed", 9));
        }));
        using var provider = services.BuildServiceProvider();
        var context = Context(new TokenRequest(
            OAuthGrantTypes.DeviceCode,
            "client",
            DeviceCode: "device-code"));
        var result = await ExecuteAsync(provider, context);
        var json = AssertError(result, status, error);
        Assert.Equal(interval, json.TryGetProperty("interval", out var value));
        if (interval) Assert.Equal(9, value.GetInt32());
    }

    [Theory]
    [InlineData("mini", true, false)]
    [InlineData("mini", false, true)]
    [InlineData("other", true, true)]
    public async Task Refresh_authentication_policy_only_bypasses_credentials_for_enabled_configured_client(string clientId, bool enabled, bool requireAuthentication)
    {
        var services = Services();
        services.Configure<WeChatMiniProgramOptions>(options => options.Enabled = enabled);
        services.AddSingleton(Stub<IClientService>((method, args) =>
        {
            Assert.Equal(requireAuthentication, args![1]);
            return Task.FromResult(ClientAuthenticationResult.Failure("invalid_client", "rejected"));
        }));
        using var provider = services.BuildServiceProvider();
        var result = await ExecuteAsync(
            provider,
            Context(new TokenRequest(OAuthGrantTypes.RefreshToken, clientId)));
        AssertError(result, 401, "invalid_client");
    }

    [Theory]
    [InlineData("secret")]
    [InlineData("assertion")]
    [InlineData("basic")]
    [InlineData("confidential-method")]
    public async Task Public_refresh_rejects_credentials_and_nonpublic_registration(string supplied)
    {
        var services = Services();
        services.AddSingleton(Stub<IClientService>((_, args) =>
        {
            Assert.Equal(false, args![1]);
            return Task.FromResult(ClientAuthenticationResult.Success(OAuthClient.Create(
                "mini",
                "Mini",
                allowedGrantTypes: [OAuthGrantTypes.WeChatMiniProgram],
                tokenEndpointAuthMethod: supplied == "confidential-method"
                    ? OAuthClientAuthenticationMethods.ClientSecretPost
                    : OAuthClientAuthenticationMethods.None)));
        }));
        using var provider = services.BuildServiceProvider();
        var context = Context(new TokenRequest(OAuthGrantTypes.RefreshToken, "mini",
            ClientSecret: supplied == "secret" ? "" : null,
            ClientAssertionType: supplied == "assertion" ? "" : null));
        if (supplied == "basic")
            context.HttpContext.Request.Headers.Authorization = "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes("mini:secret"));
        AssertError(await ExecuteAsync(provider, context), 401, "invalid_client");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Refresh_rotates_tokens_using_the_matching_client_policy(bool publicClient)
    {
        var clientId = publicClient ? "mini" : "client";
        var client = OAuthClient.Create(clientId, "Refresh client",
            allowedGrantTypes: [OAuthGrantTypes.RefreshToken, OAuthGrantTypes.WeChatMiniProgram],
            tokenEndpointAuthMethod: publicClient
                ? OAuthClientAuthenticationMethods.None
                : OAuthClientAuthenticationMethods.ClientSecretPost);
        var services = Services();
        services.AddSingleton(Stub<IClientService>((_, args) =>
        {
            Assert.Equal(!publicClient, args![1]);
            return Task.FromResult(ClientAuthenticationResult.Success(client));
        }));
        services.AddSingleton(Stub<ISecurityPolicyService>((_, _) => PolicyCheckResult.Success()));
        services.AddSingleton(Stub<ITokenService>((method, args) =>
        {
            Assert.Equal(nameof(ITokenService.RefreshAsync), method.Name);
            Assert.Equal("original-refresh", args![0]);
            Assert.Equal(clientId, args[1]);
            Assert.Equal(OidcScopes.OpenId, args[3]);
            return Task.FromResult(RefreshResult.Success("new-access", "new-refresh", OidcScopes.OpenId));
        }));
        using var provider = services.BuildServiceProvider();
        var result = await ExecuteAsync(provider, Context(
            new TokenRequest(
                OAuthGrantTypes.RefreshToken,
                clientId,
                RefreshToken: "original-refresh",
                Scope: OidcScopes.OpenId)));
        var json = JsonSerializer.SerializeToElement(Assert.IsType<OkObjectResult>(result).Value);
        Assert.Equal("new-access", json.GetProperty("access_token").GetString());
        Assert.Equal("new-refresh", json.GetProperty("refresh_token").GetString());
        Assert.Equal("openid", json.GetProperty("scope").GetString());
        Assert.False(json.TryGetProperty("id_token", out _));
    }

    [Theory]
    [InlineData("invalid_scope", "invalid_scope")]
    [InlineData("invalid_grant", "invalid_grant")]
    [InlineData(null, "invalid_grant")]
    public async Task Refresh_endpoint_uses_the_structured_error_code(string? serviceErrorCode, string expectedErrorCode)
    {
        var client = OAuthClient.Create(
            "client",
            "Refresh client",
            allowedGrantTypes: [OAuthGrantTypes.RefreshToken],
            tokenEndpointAuthMethod: OAuthClientAuthenticationMethods.ClientSecretPost);
        var services = Services();
        services.AddSingleton(Stub<IClientService>((_, args) =>
            Task.FromResult(ClientAuthenticationResult.Success(client))));
        services.AddSingleton(Stub<ISecurityPolicyService>((_, _) => PolicyCheckResult.Success()));
        services.AddSingleton(Stub<ITokenService>((method, _) =>
            method.Name == nameof(ITokenService.RefreshAsync)
                ? Task.FromResult(RefreshResult.Failure("refresh failed.", serviceErrorCode))
                : null));
        using var provider = services.BuildServiceProvider();

        var result = await ExecuteAsync(provider, Context(new TokenRequest(
            OAuthGrantTypes.RefreshToken,
            "client",
            "secret",
            RefreshToken: "original-refresh")));

        AssertError(result, 400, expectedErrorCode);
    }

    [Theory]
    [InlineData(OidcScopes.OpenId + " " + OidcScopes.Profile, false, true)]
    [InlineData(OidcScopes.OpenId + " " + OidcScopes.OfflineAccess, true, true)]
    [InlineData("api.read", false, false)]
    public async Task Authorization_code_preserves_oidc_context_and_scope_dependent_tokens(string requestedScope, bool refresh, bool idToken)
    {
        var user = User.Create("strategy-user", "test-password", "昵称");
        var authenticatedAt = DateTimeOffset.UtcNow.AddMinutes(-2);
        var calls = new List<string>();
        var userPolicyChecks = 0;
        var services = Services();
        services.AddSingleton(Stub<IClientService>((_, _) => Task.FromResult(ClientAuthenticationResult.Success(
            OAuthClient.Create("client", "Test")))));
        services.AddSingleton(Stub<IAuthorizationService>((method, args) =>
        {
            Assert.Equal(nameof(IAuthorizationService.ValidateAndConsumeCodeAsync), method.Name);
            Assert.Equal(new object?[] { "code", "client", "https://client/callback", "verifier" }, args![..4]);
            return Task.FromResult(AuthorizationCodeResult.Success(user.Id, "client", requestedScope, "nonce", "{}", authenticatedAt, "acr", "pwd"));
        }));
        services.AddSingleton(Stub<IUserService>((_, _) => Task.FromResult<User?>(user)));
        services.AddSingleton(Stub<ISecurityPolicyService>((method, _) =>
        {
            Assert.Equal(nameof(ISecurityPolicyService.CheckUser), method.Name);
            userPolicyChecks++;
            return PolicyCheckResult.Success();
        }));
        services.AddSingleton(Stub<ITokenService>((method, args) =>
        {
            calls.Add(method.Name);
            switch (method.Name)
            {
                case nameof(ITokenService.IssueAccessTokenWithMetadataAsync):
                    Assert.Equal("{}", args![4]);
                    return Task.FromResult(new TokenIssueResult("access", "jti", DateTime.UtcNow.AddMinutes(5)));
                case nameof(ITokenService.IssueRefreshTokenAsync):
                    Assert.Equal("{}", args![4]);
                    return Task.FromResult("refresh");
                case nameof(ITokenService.IssueIdTokenAsync):
                    Assert.Equal(new object?[] { "client", user.Id, "nonce", "access", "{}", authenticatedAt, "acr", "pwd" }, args![..8]);
                    return Task.FromResult("id");
                default: throw new InvalidOperationException(method.Name);
            }
        }));
        using var provider = services.BuildServiceProvider();
        var result = await ExecuteAsync(provider, Context(new TokenRequest(
            OAuthGrantTypes.AuthorizationCode,
            "client",
            Code: "code",
            RedirectUri: "https://client/callback",
            CodeVerifier: "verifier")));
        var json = JsonSerializer.SerializeToElement(Assert.IsType<OkObjectResult>(result).Value);
        Assert.Equal("access", json.GetProperty("access_token").GetString());
        Assert.Equal(refresh ? "refresh" : null, json.GetProperty("refresh_token").GetString());
        Assert.Equal(idToken ? "id" : null, json.GetProperty("id_token").GetString());
        Assert.Equal(300, json.GetProperty("expires_in").GetInt32());
        Assert.Equal(refresh, calls.Contains(nameof(ITokenService.IssueRefreshTokenAsync)));
        Assert.Equal(idToken, calls.Contains(nameof(ITokenService.IssueIdTokenAsync)));
        Assert.Equal(1, userPolicyChecks);
    }

    [Theory]
    [InlineData(OAuthGrantTypes.AuthorizationCode, nameof(ITokenService.IssueAccessTokenWithMetadataAsync))]
    [InlineData(OAuthGrantTypes.AuthorizationCode, nameof(ITokenService.IssueRefreshTokenAsync))]
    [InlineData(OAuthGrantTypes.AuthorizationCode, nameof(ITokenService.IssueIdTokenAsync))]
    [InlineData(OAuthGrantTypes.DeviceCode, nameof(ITokenService.IssueAccessTokenWithMetadataAsync))]
    [InlineData(OAuthGrantTypes.DeviceCode, nameof(ITokenService.IssueRefreshTokenAsync))]
    [InlineData(OAuthGrantTypes.DeviceCode, nameof(ITokenService.IssueIdTokenAsync))]
    public async Task Expected_token_issuance_failures_roll_back_and_stop_at_the_failing_stage(
        string grantType,
        string failingStage)
    {
        var user = User.Create("issuance-failure-user", "test-password", "Issuance Failure User");
        var exchange = new RollbackTrackingGrantExchange(user);
        var calls = new List<string>();
        var services = GrantStrategyServices(grantType, user, exchange);
        services.AddSingleton(Stub<ITokenService>((method, _) =>
        {
            calls.Add(method.Name);
            if (method.Name == failingStage)
                throw new TokenIssuanceException("issuance failed");
            return SuccessfulTokenStageResult(method.Name);
        }));

        using var provider = services.BuildServiceProvider();
        var result = await ExecuteGrantExchangeAsync(provider, grantType);

        AssertError(result, 400, "invalid_grant");
        Assert.Equal(ExpectedTokenCalls(failingStage), calls);
        Assert.Equal(1, exchange.Executions);
        Assert.False(exchange.CommitRequested.GetValueOrDefault(true));
        Assert.True(exchange.RollbackObserved);
    }

    [Theory]
    [InlineData(OAuthGrantTypes.AuthorizationCode)]
    [InlineData(OAuthGrantTypes.DeviceCode)]
    public async Task Expected_token_issuance_failures_log_only_safe_fields(string grantType)
    {
        var user = User.Create("issuance-log-user", "test-password", "Issuance Log User");
        var exchange = new RollbackTrackingGrantExchange(user);
        var authorizationLogger = new CollectingLogger<AuthorizationCodeGrantStrategy>();
        var deviceLogger = new CollectingLogger<DeviceCodeGrantStrategy>();
        var services = GrantStrategyServices(grantType, user, exchange);
        services.AddSingleton<ILogger<AuthorizationCodeGrantStrategy>>(authorizationLogger);
        services.AddSingleton<ILogger<DeviceCodeGrantStrategy>>(deviceLogger);

        var exceptionMessageSentinel = $"synthetic-response-message-{grantType}-sentinel";
        var innerExceptionSentinel = $"synthetic-inner-exception-{grantType}-sentinel";
        var grantSecret = $"synthetic-grant-request-{grantType}-sentinel";
        var verifierSecret = $"synthetic-code-verifier-{grantType}-sentinel";
        var clientSecret = $"synthetic-client-secret-{grantType}-sentinel";
        var issuanceException = new TokenIssuanceException(
            exceptionMessageSentinel,
            new InvalidOperationException(innerExceptionSentinel));
        services.AddSingleton(Stub<ITokenService>((method, _) =>
            method.Name == nameof(ITokenService.IssueAccessTokenWithMetadataAsync)
                ? throw issuanceException
                : null));

        var request = grantType == OAuthGrantTypes.AuthorizationCode
            ? new TokenRequest(
                grantType,
                "grant-client",
                clientSecret,
                Code: grantSecret,
                RedirectUri: "https://client/callback",
                CodeVerifier: verifierSecret)
            : new TokenRequest(
                grantType,
                "grant-client",
                clientSecret,
                DeviceCode: grantSecret);

        using var provider = services.BuildServiceProvider();
        var result = await ExecuteAsync(provider, Context(request));

        AssertError(result, 400, "invalid_grant");
        var entries = grantType == OAuthGrantTypes.AuthorizationCode
            ? authorizationLogger.Entries
            : deviceLogger.Entries;
        var otherEntries = grantType == OAuthGrantTypes.AuthorizationCode
            ? deviceLogger.Entries
            : authorizationLogger.Entries;
        var entry = Assert.Single(entries, entry => entry.Level == LogLevel.Warning);
        Assert.Empty(otherEntries);
        Assert.Null(entry.Exception);
        AssertLoggedProperty(entry, "GrantType", grantType);
        AssertLoggedProperty(entry, "ClientId", "grant-client");
        AssertLoggedProperty(entry, "UserId", user.Id.ToString());
        AssertLoggedProperty(entry, "Stage", "access_token");

        var renderedLog = entry.Message + Environment.NewLine + string.Join(
            Environment.NewLine,
            entry.Properties.Select(property => $"{property.Key}={property.Value}"));
        var syntheticSecrets = new[]
        {
            exceptionMessageSentinel,
            innerExceptionSentinel,
            grantSecret,
            verifierSecret,
            clientSecret,
        };
        foreach (var syntheticSecret in syntheticSecrets)
            Assert.False(renderedLog.Contains(syntheticSecret, StringComparison.Ordinal));
    }

    [Fact]
    public async Task Unexpected_authorization_code_signing_fault_propagates_after_rollback()
    {
        var user = User.Create("signing-failure-user", "test-password", "Signing Failure User");
        var exchange = new RollbackTrackingGrantExchange(user);
        var calls = new List<string>();
        var services = GrantStrategyServices(OAuthGrantTypes.AuthorizationCode, user, exchange);
        services.AddSingleton(Stub<ITokenService>((method, _) =>
        {
            calls.Add(method.Name);
            throw new InvalidOperationException("signing provider unavailable");
        }));

        using var provider = services.BuildServiceProvider();
        var exception = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            ExecuteGrantExchangeAsync(provider, OAuthGrantTypes.AuthorizationCode));

        Assert.Equal("signing provider unavailable", exception.Message);
        Assert.Equal([nameof(ITokenService.IssueAccessTokenWithMetadataAsync)], calls);
        Assert.Equal(1, exchange.Executions);
        Assert.Null(exchange.CommitRequested);
        Assert.True(exchange.RollbackObserved);
    }

    [Fact]
    public async Task Authorization_code_from_before_security_reset_cannot_issue_tokens()
    {
        var user = User.Create("reset-user", "test-password", "Reset user");
        var authenticatedAt = DateTimeOffset.UtcNow.AddMinutes(-2);
        user.InvalidateTokens(DateTimeOffset.UtcNow.AddMinutes(-1));
        var issuanceAttempted = false;
        var services = Services();
        services.AddSingleton(Stub<IClientService>((_, _) => Task.FromResult(ClientAuthenticationResult.Success(
            OAuthClient.Create("client", "Test")))));
        services.AddSingleton(Stub<IAuthorizationService>((_, _) => Task.FromResult(
            AuthorizationCodeResult.Success(user.Id, "client", "openid", null, null, authenticatedAt, null, "pwd"))));
        services.AddSingleton(Stub<IUserService>((_, _) => Task.FromResult<User?>(user)));
        services.AddSingleton(Stub<ISecurityPolicyService>((_, _) => PolicyCheckResult.Success()));
        services.AddSingleton(Stub<ITokenService>((_, _) => { issuanceAttempted = true; return null; }));
        using var provider = services.BuildServiceProvider();
        var result = await ExecuteAsync(provider, Context(new TokenRequest(
            OAuthGrantTypes.AuthorizationCode, "client", Code: "code", RedirectUri: "https://client/callback")));
        AssertError(result, 400, "invalid_grant");
        Assert.False(issuanceAttempted);
    }

    private static IServiceCollection GrantStrategyServices(
        string grantType,
        User user,
        IGrantExchangeTransaction exchange)
    {
        const string clientId = "grant-client";
        const string scope = OidcScopes.OpenId + " " + OidcScopes.OfflineAccess;

        var client = OAuthClient.Create(
            clientId,
            "Grant strategy client",
            allowedScopes: [OidcScopes.OpenId, OidcScopes.OfflineAccess],
            allowedGrantTypes: [grantType]);
        var services = Services();
        services.AddSingleton(exchange);
        services.AddSingleton(Stub<IClientService>((method, _) =>
            method.Name == nameof(IClientService.AuthenticateClientAsync)
                ? Task.FromResult(ClientAuthenticationResult.Success(client))
                : null));
        services.AddSingleton(Stub<ISecurityPolicyService>((method, _) =>
            method.Name == nameof(ISecurityPolicyService.CheckUser)
                ? PolicyCheckResult.Success()
                : null));

        if (grantType == OAuthGrantTypes.AuthorizationCode)
        {
            services.AddSingleton(Stub<IAuthorizationService>((method, _) =>
                method.Name == nameof(IAuthorizationService.ValidateAndConsumeCodeAsync)
                    ? Task.FromResult(AuthorizationCodeResult.Success(
                        user.Id,
                        clientId,
                        scope,
                        "nonce",
                        null,
                        DateTimeOffset.UtcNow.AddMinutes(-1),
                        "pwd",
                        "pwd"))
                    : null));
        }
        else
        {
            services.AddSingleton(Stub<IDeviceAuthorizationService>((method, _) =>
                method.Name == nameof(IDeviceAuthorizationService.PollAuthenticatedAsync)
                    ? Task.FromResult(DeviceAuthorizationPollResult.Success(user.Id, clientId, scope))
                    : null));
        }

        return services;
    }

    private static Task<IActionResult> ExecuteGrantExchangeAsync(IServiceProvider provider, string grantType)
    {
        var request = grantType == OAuthGrantTypes.AuthorizationCode
            ? new TokenRequest(
                grantType,
                "grant-client",
                "client-secret",
                Code: "authorization-code-secret",
                RedirectUri: "https://client/callback",
                CodeVerifier: "verifier")
            : new TokenRequest(
                grantType,
                "grant-client",
                "client-secret",
                DeviceCode: "device-code-secret");
        return ExecuteAsync(provider, Context(request));
    }

    private static string[] ExpectedTokenCalls(string failingStage) => failingStage switch
    {
        nameof(ITokenService.IssueAccessTokenWithMetadataAsync) =>
            [nameof(ITokenService.IssueAccessTokenWithMetadataAsync)],
        nameof(ITokenService.IssueRefreshTokenAsync) =>
            [nameof(ITokenService.IssueAccessTokenWithMetadataAsync), nameof(ITokenService.IssueRefreshTokenAsync)],
        nameof(ITokenService.IssueIdTokenAsync) =>
            [
                nameof(ITokenService.IssueAccessTokenWithMetadataAsync),
                nameof(ITokenService.IssueRefreshTokenAsync),
                nameof(ITokenService.IssueIdTokenAsync),
            ],
        _ => throw new ArgumentOutOfRangeException(nameof(failingStage), failingStage, "Unknown token issuance stage."),
    };

    private static object SuccessfulTokenStageResult(string methodName) => methodName switch
    {
        nameof(ITokenService.IssueAccessTokenWithMetadataAsync) =>
            Task.FromResult(new TokenIssueResult("access", "jti", DateTime.UtcNow.AddMinutes(5))),
        nameof(ITokenService.IssueRefreshTokenAsync) => Task.FromResult("refresh"),
        nameof(ITokenService.IssueIdTokenAsync) => Task.FromResult("id"),
        _ => throw new InvalidOperationException($"Unexpected token service call: {methodName}"),
    };

    private static IClientService AcceptingDeviceClient() => Stub<IClientService>((_, _) =>
        Task.FromResult(ClientAuthenticationResult.Success(OAuthClient.Create("client", "Device client",
            allowedGrantTypes: [OAuthGrantTypes.DeviceCode]))));

    private static IServiceCollection Services()
    {
        var services = AutoDependencyServices.Create();
        services.AddOptions();
        services.AddLogging();
        services.Configure<JwtOptions>(options => { options.Issuer = "https://issuer.example"; options.AccessTokenLifetimeMinutes = 5; });
        services.Configure<WeChatMiniProgramOptions>(options => { options.ClientId = "mini"; options.Enabled = true; });
        services.AddSingleton(Stub<IClientService>());
        services.AddSingleton(Stub<ITokenService>());
        services.AddSingleton(Stub<IAuthorizationService>());
        services.AddSingleton(Stub<IDeviceAuthorizationService>());
        services.AddSingleton(Stub<IUserService>());
        services.AddSingleton<NexusAuth.Domain.Repositories.IGrantExchangeTransaction, TestGrantExchangeTransaction>();
        services.AddSingleton(Stub<ISecurityPolicyService>());
        services.AddSingleton(Stub<IWeChatMiniProgramLoginService>());
        services.AddSingleton(Stub<IUserRepository>());
        return services.AddTokenGrantStrategies();
    }

    private static TokenGrantContext Context(TokenRequest input)
    {
        var context = new DefaultHttpContext();
        context.Request.Scheme = "https";
        context.Request.Host = new HostString("auth.example");
        context.Request.PathBase = "/identity";
        context.Request.Path = "/connect/token";
        return new TokenGrantContext(context, input);
    }

    private static Task<IActionResult> ExecuteAsync(
        IServiceProvider serviceProvider,
        TokenGrantContext context,
        CancellationToken ct = default)
    {
        var controller = new TokenController(serviceProvider)
        {
            ControllerContext = new ControllerContext { HttpContext = context.HttpContext }
        };
        var request = context.Request;
        return controller.Token(
            request.GrantType,
            request.ClientId,
            request.ClientSecret,
            request.Code,
            request.RedirectUri,
            request.CodeVerifier,
            request.Scope,
            request.RefreshToken,
            request.DeviceCode,
            request.ClientAssertionType,
            request.ClientAssertion,
            request.Nickname,
            ct);
    }

    private static JsonElement AssertError(IActionResult result, int status, string error)
    {
        var value = Assert.IsAssignableFrom<ObjectResult>(result);
        Assert.Equal(status, value.StatusCode);
        var json = JsonSerializer.SerializeToElement(value.Value);
        Assert.Equal(error, json.GetProperty("error").GetString());
        return json;
    }

    private static void AssertCacheHeaders(TokenGrantContext context)
    {
        Assert.Equal("no-store", context.HttpContext.Response.Headers.CacheControl.ToString());
        Assert.Equal("no-cache", context.HttpContext.Response.Headers.Pragma.ToString());
    }

    private static void AssertLoggedProperty(LogEntry entry, string name, string expectedValue)
    {
        var property = Assert.Single(entry.Properties, property => property.Key == name);
        Assert.Equal(expectedValue, property.Value?.ToString());
    }

    private static T Stub<T>(Func<MethodInfo, object?[]?, object?>? handler = null) where T : class
    {
        var service = DispatchProxy.Create<T, ServiceProxy>();
        ((ServiceProxy)(object)service).Handler = handler ?? ((method, _) => throw new InvalidOperationException($"Unexpected call: {method.Name}"));
        return service;
    }

    private sealed class CollectingLogger<T> : ILogger<T>
    {
        public List<LogEntry> Entries { get; } = [];

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            var properties = state is IEnumerable<KeyValuePair<string, object?>> values
                ? values.ToArray()
                : [];
            Entries.Add(new LogEntry(logLevel, formatter(state, exception), exception, properties));
        }
    }

    private sealed class ConcurrentWeChatGrantHarness : IDisposable
    {
        private const string ClientId = "mini";
        private const string FullScope = OidcScopes.OpenId + " " + OidcScopes.Profile + " " + OidcScopes.OfflineAccess;
        private readonly TaskCompletionSource<bool> bothProvisioning = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly HttpClient weChatClient;
        private readonly ConcurrentQueue<Guid> candidateIds = [];
        private readonly ConcurrentQueue<string> tokenCalls = [];
        private readonly ServiceProvider provider;
        private int getOrCreateCalls;
        private int userUpdateCalls;

        public ConcurrentWeChatGrantHarness(User winner, TestSecurityPolicy policy)
        {
            Winner = winner;
            weChatClient = new HttpClient(new StaticWeChatHandler());
            var clientFactory = Stub<IHttpClientFactory>((method, _) =>
                method.Name == nameof(IHttpClientFactory.CreateClient) ? weChatClient : null);
            var users = HardeningProxy.Create<IUserRepository>((method, _) =>
            {
                if (method.Name == nameof(IUserRepository.UpdateAsync))
                    Interlocked.Increment(ref userUpdateCalls);
                return null;
            });
            var identities = HardeningProxy.Create<IUserExternalIdentityRepository>((method, args) =>
            {
                switch (method.Name)
                {
                    case nameof(IUserExternalIdentityRepository.FindBySubjectAsync):
                        return Task.FromResult<UserExternalIdentity?>(null);
                    case nameof(IUserExternalIdentityRepository.GetOrCreateUserAsync):
                        var candidate = (User)args![0]!;
                        candidateIds.Enqueue(candidate.Id);
                        if (Interlocked.Increment(ref getOrCreateCalls) == 2)
                            bothProvisioning.TrySetResult(true);
                        return WaitForConcurrentWinnerAsync();
                    default:
                        return null;
                }
            });
            var loginService = new WeChatMiniProgramLoginService(
                clientFactory,
                users,
                identities,
                Options.Create(new WeChatMiniProgramOptions
                {
                    Enabled = true,
                    AutoProvisionUsers = true,
                    AppId = "wx-concurrent-app",
                    AppSecret = "test-secret",
                    Code2SessionEndpoint = "https://wechat.example.test/sns/jscode2session",
                }),
                NullLogger<WeChatMiniProgramLoginService>.Instance,
                policy.Service);
            var client = OAuthClient.Create(
                ClientId,
                "Mini",
                allowedScopes: [OidcScopes.OpenId, OidcScopes.Profile, OidcScopes.OfflineAccess],
                allowedGrantTypes: [OAuthGrantTypes.WeChatMiniProgram, OAuthGrantTypes.RefreshToken],
                tokenEndpointAuthMethod: OAuthClientAuthenticationMethods.None);
            var clients = Stub<IClientService>((method, args) => method.Name switch
            {
                nameof(IClientService.AuthenticateClientAsync) =>
                    Task.FromResult(ClientAuthenticationResult.Success(client)),
                nameof(IClientService.ValidateScopesAsync) =>
                    Task.FromResult(ScopeValidationResult.Success((string)args![1]!)),
                _ => null,
            });
            var tokens = Stub<ITokenService>((method, _) =>
            {
                tokenCalls.Enqueue(method.Name);
                return method.Name switch
                {
                    nameof(ITokenService.IssueAccessTokenWithMetadataAsync) =>
                        Task.FromResult(new TokenIssueResult("access", "jti", DateTime.UtcNow.AddMinutes(5))),
                    nameof(ITokenService.IssueRefreshTokenAsync) => Task.FromResult("refresh"),
                    nameof(ITokenService.IssueIdTokenAsync) => Task.FromResult("id"),
                    _ => null,
                };
            });

            var services = Services();
            services.AddSingleton(clientFactory);
            services.AddSingleton(clients);
            services.AddSingleton(tokens);
            services.AddSingleton(policy.Service);
            services.AddSingleton(users);
            services.AddSingleton(identities);
            services.AddSingleton<IWeChatMiniProgramLoginService>(loginService);
            provider = services.BuildServiceProvider();
        }

        public User Winner { get; }
        public int GetOrCreateCalls => Volatile.Read(ref getOrCreateCalls);
        public int UserUpdateCalls => Volatile.Read(ref userUpdateCalls);
        public IReadOnlyList<Guid> CandidateIds => candidateIds.ToArray();
        public IReadOnlyList<string> TokenCalls => tokenCalls.ToArray();

        public Task<IActionResult> ExecuteAsync(string code, string? nickname = null)
        {
            var context = Context(new TokenRequest(
                OAuthGrantTypes.WeChatMiniProgram,
                ClientId,
                Code: code,
                Scope: FullScope,
                Nickname: nickname));
            context.HttpContext.Request.ContentType = "application/x-www-form-urlencoded";
            context.HttpContext.Request.ContentLength = 0;
            return TokenGrantStrategyTests.ExecuteAsync(provider, context);
        }

        public void Dispose()
        {
            provider.Dispose();
            weChatClient.Dispose();
        }

        private async Task<User> WaitForConcurrentWinnerAsync()
        {
            var completed = await Task.WhenAny(
                bothProvisioning.Task,
                Task.Delay(TimeSpan.FromSeconds(10)));
            if (completed != bothProvisioning.Task)
                throw new TimeoutException("Concurrent WeChat provisioning did not reach the repository.");
            return Winner;
        }
    }

    private sealed class StaticWeChatHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    """{"openid":"same-openid","unionid":"same-unionid","session_key":"server-only"}""",
                    Encoding.UTF8,
                    "application/json"),
            });
    }

    private sealed class RollbackTrackingGrantExchange(User user) : IGrantExchangeTransaction
    {
        public int Executions { get; private set; }
        public bool? CommitRequested { get; private set; }
        public bool RollbackObserved { get; private set; }

        public async Task<T> ExecuteAsync<T>(Func<CancellationToken, Task<(T Result, bool Commit)>> action, CancellationToken ct)
        {
            Executions++;
            try
            {
                var (result, commit) = await action(ct);
                CommitRequested = commit;
                if (!commit)
                    RollbackObserved = true;
                return result;
            }
            catch
            {
                RollbackObserved = true;
                throw;
            }
        }

        public Task<User?> LockUserAsync(Guid userId, CancellationToken ct) => Task.FromResult<User?>(user);
    }

    private sealed record LogEntry(
        LogLevel Level,
        string Message,
        Exception? Exception,
        IReadOnlyList<KeyValuePair<string, object?>> Properties);

    public class ServiceProxy : DispatchProxy
    {
        public Func<MethodInfo, object?[]?, object?> Handler { get; set; } = null!;
        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args) => Handler(targetMethod!, args);
    }

}
