using NexusAuth.Application.Services.Tokens;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NexusAuth.Shared.DependencyInjection;
using NexusAuth.Shared.OAuth;
using NexusAuth.Domain.Repositories;
using static NexusAuth.Host.TokenEndpoint.TokenGrantHelper;

namespace NexusAuth.Host.TokenEndpoint;

[KeyedService(typeof(ITokenGrantStrategy), OAuthGrantTypes.AuthorizationCode)]
public class AuthorizationCodeGrantStrategy(
    IAuthorizationService authorizationService,
    ITokenService tokenService,
    IClientService clientService,
    ISecurityPolicyService securityPolicyService,
    IOptions<JwtOptions> jwtOptions,
    IGrantExchangeTransaction exchange,
    ILogger<AuthorizationCodeGrantStrategy> logger)
    : ITokenGrantStrategy
{
    public async Task<IActionResult> ExecuteAsync(TokenGrantContext context, CancellationToken ct)
    {
        var authentication = ParseClientAuthentication(context, jwtOptions.Value.Issuer);
        if (authentication is null)
            return InvalidClient(context.HttpContext);

        var code = context.Request.Code;
        var redirectUri = context.Request.RedirectUri;
        var codeVerifier = context.Request.CodeVerifier;
        if (string.IsNullOrWhiteSpace(authentication.ClientId))
            return InvalidClient(context.HttpContext);

        var clientAuthentication = await clientService.AuthenticateClientAsync(authentication, requireClientAuthentication: true, ct);
        if (!clientAuthentication.IsSuccess)
            return InvalidClient(context.HttpContext);

        if (string.IsNullOrWhiteSpace(code))
            return new BadRequestObjectResult(new { error = "invalid_request", error_description = "code is required." });

        if (string.IsNullOrWhiteSpace(redirectUri))
            return new BadRequestObjectResult(new { error = "invalid_request", error_description = "redirect_uri is required." });

        return await exchange.ExecuteAsync<IActionResult>(async transactionCt =>
        {
            var result = await authorizationService.ValidateAndConsumeCodeAsync(code, authentication.ClientId, redirectUri, codeVerifier, transactionCt);

            if (!result.IsSuccess)
                return (new BadRequestObjectResult(new { error = "invalid_grant", error_description = result.Error }), false);

            var user = await exchange.LockUserAsync(result.UserId, transactionCt);
            if (user is not { IsActive: true } || !securityPolicyService.CheckUser(user).IsSuccess)
                return (new BadRequestObjectResult(new { error = "invalid_grant", error_description = "The user account is no longer active." }), false);
            // auth_time is recorded at whole-second precision. Equality is rejected
            // conservatively so a grant cannot cross a security reset in that second.
            if (user.TokenInvalidBefore is { } cutoff
                && (result.AuthenticatedAt is null
                    || result.AuthenticatedAt.Value.ToUnixTimeSeconds() <= cutoff.ToUnixTimeSeconds()))
                return (new BadRequestObjectResult(new { error = "invalid_grant", error_description = "The authorization predates the account security reset." }), false);

            TokenIssueResult accessTokenResult;
            string? refreshToken;
            string? idToken = null;
            var issuanceStage = "access_token";
            try
            {
                accessTokenResult = await tokenService.IssueAccessTokenWithMetadataAsync(result.ClientId, result.Scope, null, result.UserId, result.ClaimsJson, transactionCt);
                issuanceStage = "refresh_token";
                refreshToken = ShouldIssueRefreshToken(result.Scope)
                    ? await tokenService.IssueRefreshTokenAsync(result.ClientId, result.UserId, result.Scope, transactionCt, result.ClaimsJson)
                    : null;
                var includeIdToken = result.Scope.Split(' ', StringSplitOptions.RemoveEmptyEntries)
                    .Contains(OidcScopes.OpenId, StringComparer.Ordinal);
                if (includeIdToken)
                {
                    issuanceStage = "id_token";
                    // 中文注释：授权码里已经保存了 OIDC 上下文，这里在换 token 时继续带到 id_token 里。
                    idToken = await tokenService.IssueIdTokenAsync(
                        result.ClientId,
                        result.UserId,
                        result.Nonce,
                        accessTokenResult.AccessToken,
                        result.ClaimsJson,
                        result.AuthenticatedAt,
                        result.Acr,
                        result.Amr,
                        transactionCt);
                }
            }
            catch (TokenIssuanceException)
            {
                logger.LogWarning(
                    "Token issuance failed. GrantType={GrantType} ClientId={ClientId} UserId={UserId} Stage={Stage}",
                    OAuthGrantTypes.AuthorizationCode,
                    result.ClientId,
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
