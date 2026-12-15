using NexusAuth.Application.Services.Tokens;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NexusAuth.Shared.DependencyInjection;
using NexusAuth.Shared.OAuth;
using NexusAuth.Domain.Repositories;
using static NexusAuth.Host.TokenEndpoint.TokenGrantHelper;

namespace NexusAuth.Host.TokenEndpoint;

[KeyedService(typeof(ITokenGrantStrategy), OAuthGrantTypes.DeviceCode)]
public class DeviceCodeGrantStrategy(
    IDeviceAuthorizationService deviceAuthorizationService,
    ITokenService tokenService,
    IClientService clientService,
    ISecurityPolicyService securityPolicyService,
    IOptions<JwtOptions> jwtOptions,
    IGrantExchangeTransaction exchange,
    ILogger<DeviceCodeGrantStrategy> logger)
    : ITokenGrantStrategy
{
    public async Task<IActionResult> ExecuteAsync(TokenGrantContext context, CancellationToken ct)
    {
        var authentication = ParseClientAuthentication(context, jwtOptions.Value.Issuer);
        if (authentication is null)
            return InvalidClient(context.HttpContext);

        var deviceCode = context.Request.DeviceCode;
        // 中文注释：device_code 分支本身只负责“兑换”，真正的 device_code 状态机在 DeviceAuthorizationService 中维护。
        if (string.IsNullOrWhiteSpace(authentication.ClientId))
            return InvalidClient(context.HttpContext);

        if (string.IsNullOrWhiteSpace(deviceCode))
            return new BadRequestObjectResult(new { error = "invalid_request", error_description = "device_code is required." });

        // A JWT assertion is single-use even if issuing tokens later fails.
        // Authenticate before the grant transaction so its replay record commits independently.
        var clientAuthentication = await clientService.AuthenticateClientAsync(authentication, requireClientAuthentication: true, ct);
        if (!clientAuthentication.IsSuccess || clientAuthentication.Client is null)
            return InvalidClient(context.HttpContext);

        return await exchange.ExecuteAsync<IActionResult>(async transactionCt =>
        {
            var result = await deviceAuthorizationService.PollAuthenticatedAsync(clientAuthentication.Client, deviceCode, transactionCt);
            if (!result.IsSuccess)
            {
                if (result.ErrorCode == "invalid_client")
                    return (InvalidClient(context.HttpContext), true);

                if (result.ErrorCode == "invalid_request")
                    return (new BadRequestObjectResult(new { error = "invalid_request", error_description = result.Error }), true);

                if (result.ErrorCode is "unauthorized_client" or "access_denied")
                    return (new BadRequestObjectResult(new { error = result.ErrorCode, error_description = result.Error }), true);

                if (result.ErrorCode is "authorization_pending" or "slow_down" or "expired_token")
                    return (new BadRequestObjectResult(new { error = result.ErrorCode, error_description = result.Error, interval = result.Interval > 0 ? (int?)result.Interval : null }), true);

                return (new BadRequestObjectResult(new { error = "invalid_grant", error_description = result.Error }), true);
            }

            var user = await exchange.LockUserAsync(result.UserId, transactionCt);
            if (user is not { IsActive: true } || !securityPolicyService.CheckUser(user).IsSuccess)
                return (new BadRequestObjectResult(new { error = "invalid_grant", error_description = "The user account is no longer active." }), false);

            // Compare after taking the same row lock used throughout issuance.
            if (user.TokenInvalidBefore is { } cutoff && (result.AuthorizedAt is null || result.AuthorizedAt <= cutoff))
                return (new BadRequestObjectResult(new { error = "invalid_grant", error_description = "Device approval is no longer valid." }), false);

            TokenIssueResult accessTokenResult;
            string? refreshToken;
            string? idToken = null;
            var issuanceStage = "access_token";
            try
            {
                accessTokenResult = await tokenService.IssueAccessTokenWithMetadataAsync(result.ClientId!, result.Scope!, null, result.UserId, null, transactionCt);
                issuanceStage = "refresh_token";
                refreshToken = ShouldIssueRefreshToken(result.Scope!)
                    ? await tokenService.IssueRefreshTokenAsync(result.ClientId!, result.UserId, result.Scope!, transactionCt)
                    : null;
                var includeIdToken = result.Scope!.Split(' ', StringSplitOptions.RemoveEmptyEntries)
                    .Contains(OidcScopes.OpenId, StringComparer.Ordinal);
                if (includeIdToken)
                {
                    issuanceStage = "id_token";
                    idToken = await tokenService.IssueIdTokenAsync(result.ClientId!, result.UserId, null, accessTokenResult.AccessToken, ct: transactionCt);
                }
            }
            catch (TokenIssuanceException)
            {
                logger.LogWarning(
                    "Token issuance failed. GrantType={GrantType} ClientId={ClientId} UserId={UserId} Stage={Stage}",
                    OAuthGrantTypes.DeviceCode,
                    result.ClientId ?? clientAuthentication.Client.ClientId,
                    result.UserId,
                    issuanceStage);
                return (TokenIssuanceFailed(), false);
            }

            return (new OkObjectResult(new
            {
                access_token = accessTokenResult.AccessToken,
                token_type = "Bearer",
                refresh_token = refreshToken,
                scope = result.Scope,
                id_token = idToken,
                expires_in = checked(jwtOptions.Value.AccessTokenLifetimeMinutes * 60),
            }), true);
        }, ct);
    }
}
