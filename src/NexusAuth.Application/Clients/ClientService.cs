using Luck.Logging.Serilog;
using Microsoft.Extensions.DependencyInjection;
using NexusAuth.Application.Clients.Authentication;
using NexusAuth.Shared.OAuth;

namespace NexusAuth.Application.Clients;

public class ClientService(
    IOAuthClientRepository clientRepository,
    IApiResourceRepository apiResourceRepository,
    IOAuthClientSecretRepository clientSecretRepository,
    IClientApiResourceRepository clientApiResourceRepository,
    IRefreshTokenRepository refreshTokenRepository,
    IServiceProvider serviceProvider,
    ILogger<ClientService> logger) : IClientService
{
    // 中文注释：每个活跃共享密钥都会让一次错误认证多做一次 BCrypt(12) 校验，限制数量以避免未认证的 CPU 放大。
    public const int MaxActiveSharedSecrets = 3;

    private const string MultipleAudiencesError =
        "Requested scopes span multiple audiences. Please request one resource audience per token.";

    #region OAuth 授权服务 (Host API 使用)

    public async Task<OAuthClient> RegisterClientAsync(
        string clientId,
        string clientName,
        string? description = null,
        IEnumerable<string>? redirectUris = null,
        IEnumerable<string>? postLogoutRedirectUris = null,
        IEnumerable<string>? allowedScopes = null,
        IEnumerable<string>? allowedGrantTypes = null,
        bool requirePkce = true,
        string tokenEndpointAuthMethod = OAuthClientAuthenticationMethods.ClientSecretBasic,
        IEnumerable<OAuthClientSecret>? clientSecrets = null,
        CancellationToken ct = default)
    {
        var existing = await clientRepository.FindByClientIdAsync(clientId, ct);
        if (existing is not null)
            throw new WorkbenchBusinessConflictException($"ClientId '{clientId}' is already registered.");

        var client = OAuthClient.Create(
            clientId,
            clientName,
            description,
            redirectUris,
            postLogoutRedirectUris,
            allowedScopes,
            allowedGrantTypes,
            requirePkce,
            tokenEndpointAuthMethod,
            clientSecrets);

        await clientRepository.AddAsync(client, ct);

        return client;
    }

    public async Task<OAuthClient?> ValidateClientAsync(
        string clientId,
        string rawClientSecret,
        CancellationToken ct = default)
    {
        var client = await clientRepository.FindByClientIdAsync(clientId, ct);

        if (client is null || !client.IsActive)
            return null;

        return client.VerifyClientSecret(rawClientSecret) ? client : null;
    }

    public async Task<ClientAuthenticationResult> AuthenticateClientAsync(
        ClientAuthenticationInput input,
        bool requireClientAuthentication,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(input.ClientId))
            return AuthenticationFailure(input.ClientId, "MissingClientId", "client_id is required.");

        var client = await clientRepository.FindByClientIdAsync(input.ClientId, ct);
        if (client is null || !client.IsActive)
            return AuthenticationFailure(input.ClientId, "ClientNotFoundOrInactive", "Client not found or inactive.");

        if (!requireClientAuthentication)
            return AuthenticationSuccess(client, "AuthenticationNotRequired");

        var hasAssertion = !string.IsNullOrWhiteSpace(input.ClientAssertion)
            || !string.IsNullOrWhiteSpace(input.ClientAssertionType);
        var hasSecret = !string.IsNullOrWhiteSpace(input.ClientSecret);

        if (hasAssertion && hasSecret)
            return AuthenticationFailure(client.ClientId, "MultipleMethods", "Multiple client authentication methods were supplied.");

        // Preserve the PR's shared-secret fallback for legacy authentication methods.
        var strategyKey = client.TokenEndpointAuthMethod switch
        {
            OAuthClientAuthenticationMethods.PrivateKeyJwt
                or OAuthClientAuthenticationMethods.ClientSecretJwt
                or OAuthClientAuthenticationMethods.ClientSecretBasic
                or OAuthClientAuthenticationMethods.ClientSecretPost => client.TokenEndpointAuthMethod,
            _ => OAuthClientAuthenticationMethods.None,
        };
        var authenticationStrategy = serviceProvider.GetRequiredKeyedService<IClientAuthenticationStrategy>(strategyKey);

        var strategyResult = await authenticationStrategy.AuthenticateAsync(input, client, ct);
        if (!strategyResult.IsSuccess)
            return AuthenticationFailure(client.ClientId, strategyResult.AuditReason, strategyResult.Error!);

        return AuthenticationSuccess(client, strategyResult.AuditReason);
    }

    public async Task<ClientValidationResult> ValidateClientForAuthorizationAsync(
        string clientId,
        string redirectUri,
        string grantType,
        string? codeChallenge = null,
        string? codeChallengeMethod = null,
        CancellationToken ct = default)
    {
        var client = await clientRepository.FindByClientIdAsync(clientId, ct);

        if (client is null || !client.IsActive)
            return ClientValidationResult.Failure("invalid_client", "Client not found or inactive.");

        if (!client.IsValidRedirectUri(redirectUri))
            return ClientValidationResult.Failure("invalid_request", "Invalid redirect_uri.");

        if (!client.IsGrantTypeAllowed(grantType))
            return ClientValidationResult.Failure("unauthorized_client",
                $"Client is not allowed to use {grantType} grant type.",
                redirectUriValidated: true);

        if (string.Equals(grantType, OAuthGrantTypes.AuthorizationCode, StringComparison.OrdinalIgnoreCase))
        {
            if (client.RequirePkce && string.IsNullOrWhiteSpace(codeChallenge))
                return ClientValidationResult.Failure("invalid_request", "code_challenge is required for this client.", redirectUriValidated: true);

            if (!string.IsNullOrWhiteSpace(codeChallenge)
                && !string.Equals(codeChallengeMethod, PkceMethods.S256, StringComparison.Ordinal))
            {
                return ClientValidationResult.Failure("invalid_request", "code_challenge_method must be S256.", redirectUriValidated: true);
            }

            if (string.IsNullOrWhiteSpace(codeChallenge)
                && !string.IsNullOrWhiteSpace(codeChallengeMethod))
            {
                return ClientValidationResult.Failure("invalid_request", "code_challenge_method requires code_challenge.", redirectUriValidated: true);
            }

            if (!string.IsNullOrWhiteSpace(codeChallenge) && !IsWellFormedCodeChallenge(codeChallenge))
            {
                return ClientValidationResult.Failure(
                    "invalid_request",
                    "code_challenge must be 43-128 base64url characters.",
                    redirectUriValidated: true);
            }
        }

        return ClientValidationResult.Success(client);
    }

    public async Task<ClientValidationResult> ValidateClientRedirectUriAsync(
        string clientId,
        string redirectUri,
        CancellationToken ct = default)
    {
        var client = await clientRepository.FindByClientIdAsync(clientId, ct);
        if (client is null || !client.IsActive)
            return ClientValidationResult.Failure("invalid_client", "Client not found or inactive.");

        if (!client.IsValidRedirectUri(redirectUri))
            return ClientValidationResult.Failure("invalid_request", "Invalid redirect_uri.");

        return ClientValidationResult.Success();
    }

    public async Task<ClientAuthenticationResult> AuthenticateClientAsync(
        string clientId,
        string? rawClientSecret,
        bool requireSecret,
        CancellationToken ct = default)
    {
        var input = new ClientAuthenticationInput(
            clientId,
            rawClientSecret,
            null,
            null,
            null,
            OAuthClientAuthenticationMethods.ClientSecretPost);
        return await AuthenticateClientAsync(input, requireSecret, ct);
    }

    public async Task<ClientAuthenticationResult> AuthenticateClientForPostLogoutAsync(
        string clientId,
        string? postLogoutRedirectUri,
        CancellationToken ct = default)
    {
        var client = await clientRepository.FindByClientIdAsync(clientId, ct);
        if (client is null || !client.IsActive)
            return ClientAuthenticationResult.Failure("invalid_client", "Client not found or inactive.");

        if (!string.IsNullOrWhiteSpace(postLogoutRedirectUri)
            && !client.IsValidPostLogoutRedirectUri(postLogoutRedirectUri))
        {
            return ClientAuthenticationResult.Failure("invalid_request", "post_logout_redirect_uri is not registered for this client.");
        }

        return ClientAuthenticationResult.Success(client);
    }

    public async Task<ScopeValidationResult> ValidateScopesAsync(
        string clientId,
        string scope,
        bool allowIdentityScopes,
        CancellationToken ct = default)
    {
        if (!OAuthScopeSyntax.IsValid(scope))
        {
            return ScopeValidationResult.Failure(
                "invalid_scope",
                string.IsNullOrWhiteSpace(scope)
                    ? "scope is required."
                    : "scope contains invalid characters.");
        }

        var client = await clientRepository.FindByClientIdAsync(clientId, ct);
        if (client is null || !client.IsActive)
            return ScopeValidationResult.Failure("invalid_client", "Client not found or inactive.");

        var requestedScopes = scope
            .Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Distinct(StringComparer.Ordinal)
            .ToArray();
        HashSet<Guid>? associatedResourceIds = null;

        foreach (var requestedScope in requestedScopes)
        {
            if (!client.AllowedScopes.Contains(requestedScope, StringComparer.Ordinal))
                return ScopeValidationResult.Failure("invalid_scope", $"Scope '{requestedScope}' is not allowed for this client.");

            if (allowIdentityScopes && OidcScopes.IsStandard(requestedScope))
                continue;

            var resource = await apiResourceRepository.FindByAudienceAsync(requestedScope, ct);
            if (resource is null || !resource.IsActive)
                return ScopeValidationResult.Failure("invalid_scope", $"Scope '{requestedScope}' does not correspond to an active resource.");

            associatedResourceIds ??= (await clientApiResourceRepository
                .GetResourcesByClientIdAsync(client.Id, ct))
                .Select(associatedResource => associatedResource.Id)
                .ToHashSet();
            if (!associatedResourceIds.Contains(resource.Id))
            {
                return ScopeValidationResult.Failure(
                    "invalid_scope",
                    $"Scope '{requestedScope}' is not assigned to this client.");
            }
        }

        // 中文注释：access token 只能携带一个资源 audience（TokenService.ResolveAudienceAsync 的规则）。
        // 在授权端 / token 端校验 scope 时就拒绝，避免授权码被消费后才在签发阶段抛出 500。
        if (requestedScopes.Count(requestedScope => !OidcScopes.IsStandard(requestedScope)) > 1)
            return ScopeValidationResult.Failure("invalid_scope", MultipleAudiencesError);

        return ScopeValidationResult.Success(string.Join(' ', requestedScopes));
    }

    #endregion

    #region 管理服务 (Workbench 使用)

    public async Task<List<ClientDto>> GetAllAsync(string? keyword = null, bool? isActive = null, CancellationToken ct = default)
    {
        var (clients, _) = await clientRepository.GetPagedAsync(keyword, isActive, 1, int.MaxValue, ct);
        return await MapClientsAsync(clients, ct);
    }

    public async Task<PagedResult<ClientDto>> GetPagedAsync(
        string? keyword = null,
        bool? isActive = null,
        int page = 1,
        int pageSize = 10,
        CancellationToken ct = default)
    {
        var normalizedPage = Math.Max(1, page);
        var normalizedPageSize = NormalizePageSize(pageSize);
        var (clients, total) = await clientRepository.GetPagedAsync(keyword, isActive, normalizedPage, normalizedPageSize, ct);
        var items = await MapClientsAsync(clients, ct);
        return new PagedResult<ClientDto>(items, total, normalizedPage, normalizedPageSize);
    }

    public async Task<ClientDto?> GetByIdAsync(Guid id, CancellationToken ct = default)
    {
        var client = await clientRepository.GetByIdAsync(id, ct);
        return client is null ? null : await MapClientAsync(client, ct);
    }

    public async Task<ClientMutationResultDto> CreateAsync(CreateClientRequest request, CancellationToken ct = default)
    {
        var clientId = Guid.NewGuid();
        var apiResourceIds = NormalizeApiResourceIds(request.ApiResourceIds);
        var allowedScopes = await MergeAllowedScopesAsync(request.AllowedScopes, apiResourceIds, ct);
        var tokenEndpointAuthMethod = ResolveTokenEndpointAuthMethod(request.TokenEndpointAuthMethod);
        GeneratedCredential? generatedCredential = null;
        var requiresGeneratedJwks = string.Equals(tokenEndpointAuthMethod, OAuthClientAuthenticationMethods.PrivateKeyJwt, StringComparison.Ordinal)
            && request.AutoGenerateJwks == true;

        var initialJwks = requiresGeneratedJwks ? null : request.Jwks;

        var client = OAuthClient.Create(
            clientId,
            request.ClientId,
            request.ClientName,
            request.Description,
            request.RedirectUris,
            request.PostLogoutRedirectUris,
            allowedScopes,
            request.AllowedGrantTypes,
            request.RequirePkce,
            tokenEndpointAuthMethod,
            jwks: initialJwks,
            jwksUri: request.JwksUri,
            requireConsent: request.RequireConsent);

        if (requiresGeneratedJwks
            || string.Equals(tokenEndpointAuthMethod, OAuthClientAuthenticationMethods.ClientSecretBasic, StringComparison.Ordinal)
            || string.Equals(tokenEndpointAuthMethod, OAuthClientAuthenticationMethods.ClientSecretPost, StringComparison.Ordinal)
            || string.Equals(tokenEndpointAuthMethod, OAuthClientAuthenticationMethods.ClientSecretJwt, StringComparison.Ordinal))
        {
            generatedCredential = GenerateCredential(client.Id, tokenEndpointAuthMethod, request.AutoGenerateJwks, request.Description);

            if (!string.IsNullOrWhiteSpace(generatedCredential.Jwks))
                client.SetJwks(generatedCredential.Jwks);
        }

        return await clientRepository.ExecuteInTransactionAsync(async transactionCt =>
        {
            await clientRepository.AddAsync(client, transactionCt);

            if (generatedCredential?.Secret is not null)
                await clientSecretRepository.AddAsync(generatedCredential.Secret, transactionCt);

            foreach (var apiResourceId in apiResourceIds)
            {
                var association = ClientApiResource.Create(client.Id, apiResourceId);
                await clientApiResourceRepository.AddAsync(association, transactionCt);
            }

            return new ClientMutationResultDto(
                await MapClientAsync(client, transactionCt),
                generatedCredential?.Dto);
        }, ct);
    }

    public async Task<ClientDto> UpdateAsync(Guid id, UpdateClientRequest request, CancellationToken ct = default)
    {
        var client = await clientRepository.GetByIdAsync(id, ct) ?? throw new KeyNotFoundException($"Client with id {id} not found.");
        EnsureNotSystemManaged(client);
        var apiResourceIds = request.ApiResourceIds is null
            ? null
            : NormalizeApiResourceIds(request.ApiResourceIds);
        var allowedScopes = request.AllowedScopes;
        IReadOnlyList<ApiResource>? existingResources = null;
        if (apiResourceIds is not null || request.AllowedScopes is not null)
        {
            existingResources = await clientApiResourceRepository.GetResourcesByClientIdAsync(id, ct);
            var targetApiResourceIds = apiResourceIds ?? existingResources.Select(resource => resource.Id).ToList();
            var standardScopes = request.AllowedScopes
                ?? client.AllowedScopes.Except(
                    existingResources.Select(resource => resource.Audience).Where(audience => !OidcScopes.IsStandard(audience)),
                    StringComparer.Ordinal);

            allowedScopes = await MergeAllowedScopesAsync(standardScopes, targetApiResourceIds, ct);
        }

        var tokenEndpointAuthMethod = request.TokenEndpointAuthMethod is null
            ? client.TokenEndpointAuthMethod
            : ResolveTokenEndpointAuthMethod(request.TokenEndpointAuthMethod);
        var wasActive = client.IsActive;

        return await clientRepository.ExecuteInTransactionAsync(async transactionCt =>
        {
            client.Update(
                request.ClientName,
                request.Description,
                request.RedirectUris,
                request.PostLogoutRedirectUris,
                allowedScopes,
                request.AllowedGrantTypes,
                request.RequirePkce,
                request.IsActive,
                tokenEndpointAuthMethod,
                jwks: request.Jwks,
                jwksUri: request.JwksUri,
                requireConsent: request.RequireConsent);

            await clientRepository.UpdateAsync(client, transactionCt);

            if (wasActive && !client.IsActive)
            {
                // 中文注释：停用客户端时撤销其 refresh token，避免重新启用后旧授权自动复活。
                await refreshTokenRepository.RevokeAllForClientAsync(client.ClientId, transactionCt);
                logger.LogLuckInformation(
                    "Client deactivated; refresh tokens revoked. ClientId={ClientId} Outcome={Outcome}",
                    [client.ClientId, "ClientRefreshTokensRevoked"]);
            }

            if (apiResourceIds is not null)
            {
                var existingIds = (existingResources ?? []).Select(resource => resource.Id).ToHashSet();

                var toAdd = apiResourceIds.Except(existingIds);
                foreach (var apiResourceId in toAdd)
                {
                    var association = ClientApiResource.Create(client.Id, apiResourceId);
                    await clientApiResourceRepository.AddAsync(association, transactionCt);
                }

                var toRemove = existingIds.Except(apiResourceIds);
                foreach (var apiResourceId in toRemove)
                {
                    await clientApiResourceRepository.RemoveAsync(client.Id, apiResourceId, transactionCt);
                }
            }

            return await MapClientAsync(client, transactionCt);
        }, ct);
    }

    public async Task<ClientMutationResultDto> GenerateCredentialAsync(Guid id, GenerateClientCredentialRequest request, CancellationToken ct = default)
    {
        var client = await clientRepository.GetByIdAsync(id, ct) ?? throw new KeyNotFoundException($"Client with id {id} not found.");
        EnsureNotSystemManaged(client);
        var tokenEndpointAuthMethod = ResolveCredentialAuthMethod(client, request.TokenEndpointAuthMethod);
        EnsureSharedSecretCapacity(client, tokenEndpointAuthMethod);
        var generatedCredential = GenerateCredential(client.Id, tokenEndpointAuthMethod, request.AutoGenerateJwks, request.Description);
        return await clientRepository.ExecuteInTransactionAsync(async transactionCt =>
        {
            if (generatedCredential.Secret is not null)
            {
                await clientSecretRepository.AddAsync(generatedCredential.Secret, transactionCt);
            }
            else if (!string.IsNullOrWhiteSpace(generatedCredential.Jwks))
            {
                client.SetJwks(generatedCredential.Jwks);
                await clientRepository.UpdateAsync(client, transactionCt);
            }

            var updated = await GetByIdAsync(id, transactionCt)
                ?? throw new KeyNotFoundException($"Client with id {id} not found.");
            return new ClientMutationResultDto(updated, generatedCredential.Dto);
        }, ct);
    }

    public async Task<ClientMutationResultDto> ResetCredentialAsync(Guid id, GenerateClientCredentialRequest request, CancellationToken ct = default)
    {
        var client = await clientRepository.GetByIdAsync(id, ct) ?? throw new KeyNotFoundException($"Client with id {id} not found.");
        EnsureNotSystemManaged(client);
        var tokenEndpointAuthMethod = ResolveCredentialAuthMethod(client, request.TokenEndpointAuthMethod);
        EnsureCredentialGenerationSupported(tokenEndpointAuthMethod);

        if (string.Equals(tokenEndpointAuthMethod, OAuthClientAuthenticationMethods.PrivateKeyJwt, StringComparison.Ordinal))
            throw new WorkbenchBusinessConflictException("private_key_jwt does not use shared secret reset. Update the registered JWKS instead.");

        var generatedCredential = GenerateCredential(client.Id, tokenEndpointAuthMethod, request.AutoGenerateJwks, request.Description);
        if (generatedCredential.Secret is null)
            throw new InvalidOperationException("Shared secret generation failed.");

        var result = await clientRepository.ExecuteInTransactionAsync(async transactionCt =>
        {
            foreach (var secret in client.ClientSecrets.Where(secret => secret.IsActive && secret.Type == OAuthClientSecret.TypeSharedSecret))
                secret.Disable();

            await clientSecretRepository.AddAsync(generatedCredential.Secret, transactionCt);

            // 重置凭据时一并撤销已签发的 access token 和 refresh token。
            client.InvalidateAccessTokens(DateTimeOffset.UtcNow);
            await clientRepository.UpdateAsync(client, transactionCt);
            await refreshTokenRepository.RevokeAllForClientAsync(client.ClientId, transactionCt);

            var updated = await GetByIdAsync(id, transactionCt)
                ?? throw new KeyNotFoundException($"Client with id {id} not found.");
            return new ClientMutationResultDto(updated, generatedCredential.Dto);
        }, ct);
        logger.LogLuckInformation(
            "Client credential reset; access and refresh tokens revoked. ClientId={ClientId} Outcome={Outcome}",
            [client.ClientId, "ClientTokensRevoked"]);
        return result;
    }

    public async Task DeleteAsync(Guid id, CancellationToken ct = default)
    {
        var client = await clientRepository.GetByIdAsync(id, ct);
        if (client is null)
            throw new KeyNotFoundException($"Client with id {id} not found.");
        EnsureNotSystemManaged(client);

        // 中文注释：授权、设备授权、资源映射和客户端删除由 repository 在同一事务中完成，
        // 避免清理成功但客户端删除失败，或删除成功但旧授权仍可复活。
        await clientRepository.DeleteAsync(client, ct);

        logger.LogLuckInformation(
            "Client deleted; outstanding grants invalidated. ClientId={ClientId} Outcome={Outcome}",
            [client.ClientId, "ClientDeleted"]);
    }

    #endregion

    private ClientAuthenticationResult AuthenticationSuccess(
        OAuthClient client,
        string outcome)
    {
        logger.LogLuckInformation(
            "Client authentication succeeded. ClientId={ClientId} Outcome={Outcome}",
            [client.ClientId, outcome]);

        return ClientAuthenticationResult.Success(client);
    }

    private ClientAuthenticationResult AuthenticationFailure(
        string? clientId,
        string reasonCode,
        string error)
    {
        logger.LogLuckWarning(
            "Client authentication failed. Reason={ReasonCode} Outcome={Outcome}",
            [reasonCode, reasonCode]);

        return ClientAuthenticationResult.Failure("invalid_client", error);
    }

    private static bool IsWellFormedCodeChallenge(string codeChallenge)
    {
        // 中文注释：仅支持 S256，code_challenge = BASE64URL(SHA256(verifier))，长度与字符集按 RFC 7636 §4.2 校验。
        return codeChallenge.Length is >= 43 and <= 128
            && codeChallenge.All(character => char.IsAsciiLetterOrDigit(character) || character is '-' or '_');
    }

    private static void EnsureSharedSecretCapacity(OAuthClient client, string tokenEndpointAuthMethod)
    {
        if (string.Equals(tokenEndpointAuthMethod, OAuthClientAuthenticationMethods.PrivateKeyJwt, StringComparison.Ordinal)
            || string.Equals(tokenEndpointAuthMethod, OAuthClientAuthenticationMethods.None, StringComparison.Ordinal))
            return;

        var activeSharedSecrets = client.ClientSecrets.Count(secret =>
            secret.IsActive && string.Equals(secret.Type, OAuthClientSecret.TypeSharedSecret, StringComparison.Ordinal));
        if (activeSharedSecrets >= MaxActiveSharedSecrets)
        {
            throw new WorkbenchBusinessConflictException(
                $"A client can have at most {MaxActiveSharedSecrets} active shared secrets. Reset the client credential to replace them.");
        }
    }

    private static GeneratedCredential GenerateCredential(Guid clientId, string tokenEndpointAuthMethod, bool? autoGenerateJwks, string? description)
    {
        EnsureCredentialGenerationSupported(tokenEndpointAuthMethod);

        if (string.Equals(tokenEndpointAuthMethod, OAuthClientAuthenticationMethods.PrivateKeyJwt, StringComparison.Ordinal))
        {
            if (autoGenerateJwks is false)
                throw new ArgumentException("private_key_jwt credential generation only supports automatic JWKS generation.");

            var keyId = Guid.NewGuid().ToString("N");
            using var rsa = RSA.Create(2048);
            var parameters = rsa.ExportParameters(false);
            var privateKeyPem = ExportPrivateKeyPem(rsa);
            var jwks = JsonSerializer.Serialize(new
            {
                keys = new[]
                {
                    new
                    {
                        kty = "RSA",
                        use = "sig",
                        alg = SecurityAlgorithms.RsaSha256,
                        kid = keyId,
                        n = Base64UrlEncoder.Encode(parameters.Modulus),
                        e = Base64UrlEncoder.Encode(parameters.Exponent),
                    }
                }
            });

            var dto = new GeneratedClientCredentialDto(
                "jwks",
                null,
                privateKeyPem,
                jwks,
                description);

            return new GeneratedCredential(null, dto, jwks);
        }

        if (string.Equals(tokenEndpointAuthMethod, OAuthClientAuthenticationMethods.ClientSecretBasic, StringComparison.Ordinal)
            || string.Equals(tokenEndpointAuthMethod, OAuthClientAuthenticationMethods.ClientSecretPost, StringComparison.Ordinal)
            || string.Equals(tokenEndpointAuthMethod, OAuthClientAuthenticationMethods.ClientSecretJwt, StringComparison.Ordinal))
        {
            var secretValue = GenerateSecretValue();
            var secret = OAuthClientSecret.CreateSharedSecret(
                clientId,
                secretValue,
                description,
                persistPlainValue: string.Equals(tokenEndpointAuthMethod, OAuthClientAuthenticationMethods.ClientSecretJwt, StringComparison.Ordinal));
            var dto = new GeneratedClientCredentialDto(
                OAuthClientSecret.TypeSharedSecret,
                secretValue,
                null,
                null,
                description);

            return new GeneratedCredential(secret, dto);
        }

        throw new ArgumentException($"Unsupported token_endpoint_auth_method '{tokenEndpointAuthMethod}'.");
    }

    private static void EnsureCredentialGenerationSupported(string tokenEndpointAuthMethod)
    {
        if (string.Equals(tokenEndpointAuthMethod, OAuthClientAuthenticationMethods.None, StringComparison.Ordinal))
            throw new ArgumentException("token_endpoint_auth_method 'none' does not use client credentials.");
    }

    private static string GenerateSecretValue()
    {
        return Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(32));
    }

    private static string ExportPrivateKeyPem(RSA rsa)
    {
        var privateKeyBytes = rsa.ExportPkcs8PrivateKey();
        var base64 = Convert.ToBase64String(privateKeyBytes);
        var builder = new StringBuilder();
        builder.AppendLine("-----BEGIN PRIVATE KEY-----");

        for (var i = 0; i < base64.Length; i += 64)
        {
            builder.AppendLine(base64.Substring(i, Math.Min(64, base64.Length - i)));
        }

        builder.Append("-----END PRIVATE KEY-----");
        return builder.ToString();
    }

    private static string ResolveTokenEndpointAuthMethod(string? tokenEndpointAuthMethod)
    {
        return string.IsNullOrWhiteSpace(tokenEndpointAuthMethod)
            ? OAuthClientAuthenticationMethods.ClientSecretBasic
            : tokenEndpointAuthMethod.Trim();
    }

    private static string ResolveCredentialAuthMethod(OAuthClient client, string? requestedMethod)
    {
        var method = string.IsNullOrWhiteSpace(requestedMethod)
            ? client.TokenEndpointAuthMethod
            : requestedMethod.Trim();

        if (!client.AllowsTokenEndpointAuthMethod(method))
            throw new WorkbenchBusinessConflictException($"Client does not allow token_endpoint_auth_method '{method}'.");

        return method;
    }

    private static int NormalizePageSize(int pageSize)
    {
        return pageSize <= 0 ? 10 : Math.Min(pageSize, 100);
    }

    private static List<Guid> NormalizeApiResourceIds(IEnumerable<Guid>? apiResourceIds)
    {
        return apiResourceIds?.Distinct().ToList() ?? [];
    }

    private async Task<List<string>> MergeAllowedScopesAsync(
        IEnumerable<string>? standardScopes,
        IReadOnlyCollection<Guid> apiResourceIds,
        CancellationToken ct)
    {
        var requestedScopes = standardScopes?
            .Where(scope => !string.IsNullOrWhiteSpace(scope))
            .Select(scope => scope.Trim())
            .Distinct(StringComparer.Ordinal)
            .ToList() ?? [];

        var resources = await apiResourceRepository.FindByIdsAsync(apiResourceIds, ct);
        var foundResourceIds = resources.Select(resource => resource.Id).ToHashSet();
        var missingResourceIds = apiResourceIds.Where(apiResourceId => !foundResourceIds.Contains(apiResourceId)).ToList();
        if (missingResourceIds.Count > 0)
            throw new KeyNotFoundException($"Api resource with id {missingResourceIds[0]} not found.");

        if (resources.Any(resource => resource.IsSystemManaged))
            throw new WorkbenchBusinessConflictException("Resources managed by Workbench configuration cannot be assigned through client management.");

        var resourceAudiences = resources
            .Select(resource => resource.Audience)
            .ToHashSet(StringComparer.Ordinal);
        var invalidScope = requestedScopes.FirstOrDefault(scope =>
            !OidcScopes.IsStandard(scope) && !resourceAudiences.Contains(scope));
        if (invalidScope is not null)
        {
            throw new ArgumentException(
                $"Scope '{invalidScope}' must be a standard OIDC scope or the audience of a selected API resource.",
                nameof(standardScopes));
        }

        var allowedScopes = requestedScopes
            .Where(OidcScopes.IsStandard)
            .ToList();
        allowedScopes.AddRange(resourceAudiences);

        return [.. allowedScopes.Distinct(StringComparer.Ordinal)];
    }

    private async Task<List<ClientDto>> MapClientsAsync(IEnumerable<OAuthClient> clients, CancellationToken ct)
    {
        var clientList = clients.ToList();
        if (clientList.Count == 0)
        {
            return [];
        }

        var resourceIdsByClientId = await clientApiResourceRepository
            .GetApiResourceIdsByClientIdsAsync(clientList.Select(client => client.Id), ct);

        return [.. clientList.Select(client => MapClient(
            client,
            resourceIdsByClientId.GetValueOrDefault(client.Id, [])))];
    }

    private async Task<ClientDto> MapClientAsync(OAuthClient client, CancellationToken ct)
    {
        var resources = await clientApiResourceRepository.GetResourcesByClientIdAsync(client.Id, ct);
        return MapClient(client, resources.Select(resource => resource.Id));
    }

    private static ClientDto MapClient(OAuthClient client, IEnumerable<Guid> apiResourceIds)
    {
        return new ClientDto(
            client.Id,
            client.ClientId,
            [.. client.ClientSecrets.Select(MapCredential)],
            client.TokenEndpointAuthMethod,
            client.Jwks,
            client.JwksUri,
            client.ClientName,
            client.Description,
            client.RedirectUris,
            client.PostLogoutRedirectUris,
            client.AllowedScopes,
            client.AllowedGrantTypes,
            client.RequirePkce,
            client.IsActive,
            client.CreatedAt,
            client.RequireConsent,
            client.IsSystemManaged)
        {
            ApiResourceIds = [.. apiResourceIds],
        };
    }

    private static ClientCredentialDto MapCredential(OAuthClientSecret secret)
    {
        return new ClientCredentialDto(
            secret.Id,
            secret.Type,
            secret.IsActive,
            secret.CreatedAt);
    }

    private static void EnsureNotSystemManaged(OAuthClient client)
    {
        if (client.IsSystemManaged)
            throw new WorkbenchBusinessConflictException($"Client '{client.ClientId}' is managed by Workbench configuration (由 Workbench 配置托管).");
    }

    private sealed record GeneratedCredential(
        OAuthClientSecret? Secret,
        GeneratedClientCredentialDto Dto,
        string? Jwks = null);
}

public sealed class WorkbenchBusinessConflictException(string message) : InvalidOperationException(message);
