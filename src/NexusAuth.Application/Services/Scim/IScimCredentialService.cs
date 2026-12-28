using Luck.Framework.Infrastructure.DependencyInjectionModule;

namespace NexusAuth.Application.Services.Scim;

public interface IScimCredentialService : IScopedDependency
{
    Task<bool> ValidateAsync(string rawToken, string requiredScope, CancellationToken ct = default);
    /// <summary>
    /// Distinguishes an unusable token (401) from a valid token that lacks the scope (403).
    /// </summary>
    Task<ScimCredentialValidationResult> AuthorizeAsync(string rawToken, string requiredScope, CancellationToken ct = default);
    /// <summary>
    /// Authenticates a credential and returns its stable id so SCIM resources can
    /// be scoped to the provisioning connection that owns them.
    /// </summary>
    Task<ScimCredentialAuthorization> AuthenticateAsync(string rawToken, string requiredScope, CancellationToken ct = default);
    Task<ScimCredentialCreated> CreateAsync(string name, IReadOnlyCollection<string>? scopes, DateTimeOffset? expiresAt, CancellationToken ct = default);
    Task<IReadOnlyList<ScimCredentialSummary>> GetAllAsync(CancellationToken ct = default);
    Task<ScimCredentialSummary?> UpdateAsync(Guid id, string name, IReadOnlyCollection<string>? scopes, DateTimeOffset? expiresAt, bool isActive, CancellationToken ct = default);
    Task<bool> RevokeAsync(Guid id, CancellationToken ct = default);
}

public enum ScimCredentialValidationResult
{
    InvalidToken,
    InsufficientScope,
    Granted,
}

public sealed record ScimCredentialAuthorization(
    ScimCredentialValidationResult Result,
    Guid? CredentialId = null)
{
    // Insufficient scope never grants a provisioning identity.
    public Guid? DeniedCredentialId { get; init; }
}
