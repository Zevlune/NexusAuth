using Luck.DDD.Domain.Repositories;
using Luck.Framework.Infrastructure.DependencyInjectionModule;
using NexusAuth.Domain.AggregateRoots.Users;

namespace NexusAuth.Domain.Repositories;

public interface IUserRepository : IAggregateRootRepository<User, Guid>, IScopedDependency
{
    Task<User?> FindByUsernameAsync(string username, CancellationToken ct = default);

    Task<User?> FindByExternalIdAsync(string externalId, CancellationToken ct = default);

    Task<User?> FindScimByExternalIdAsync(
        Guid provisionedByCredentialId,
        string externalId,
        CancellationToken ct = default)
    {
        RequireProvisioningCredentialId(provisionedByCredentialId);
        ArgumentException.ThrowIfNullOrWhiteSpace(externalId);
        return Task.FromResult(FindAll(user =>
            user.ProvisionedByCredentialId == provisionedByCredentialId
            && user.ExternalId == externalId.Trim()).FirstOrDefault());
    }

    Task<User?> FindByEmailAsync(string email, CancellationToken ct = default);

    Task<User?> FindByPhoneNumberAsync(string phoneNumber, CancellationToken ct = default);

    Task<User?> FindByIdAsync(Guid id, CancellationToken ct = default);

    Task<IUserAuthenticationAttempt?> BeginAuthenticationAttemptAsync(
        Guid userId,
        CancellationToken ct = default);

    /// <summary>
    /// SCIM listing. System accounts are never returned to provisioning clients.
    /// </summary>
    Task<(IReadOnlyList<User> Items, int Total)> GetScimPagedAsync(
        string? userName,
        string? externalId,
        bool? isActive,
        string? email,
        int startIndex,
        int count,
        CancellationToken ct = default);

    Task<(IReadOnlyList<User> Items, int Total)> GetScimPagedAsync(
        Guid provisionedByCredentialId,
        string? userName,
        string? externalId,
        bool? isActive,
        string? email,
        int startIndex,
        int count,
        CancellationToken ct = default)
    {
        RequireProvisioningCredentialId(provisionedByCredentialId);
        var query = FindAll(user =>
            user.ProvisionedByCredentialId == provisionedByCredentialId && !user.IsSystemAccount);
        if (!string.IsNullOrWhiteSpace(userName))
            query = query.Where(user => user.Username == userName);
        if (!string.IsNullOrWhiteSpace(externalId))
            query = query.Where(user => user.ExternalId == externalId);
        if (isActive.HasValue)
            query = query.Where(user => user.IsActive == isActive.Value);
        if (!string.IsNullOrWhiteSpace(email))
            query = query.Where(user => user.Email == email.ToLowerInvariant());

        var total = query.Count();
        var items = query.OrderBy(user => user.Id)
            .Skip(startIndex - 1)
            .Take(count)
            .ToList();
        return Task.FromResult<(IReadOnlyList<User> Items, int Total)>((items, total));
    }

    Task<(IReadOnlyList<User> Items, int Total)> GetAdminPagedAsync(
        string? keyword,
        bool? isActive,
        int page,
        int pageSize,
        CancellationToken ct = default);

    Task AddAsync(User user, CancellationToken ct = default);

    Task UpdateAsync(User user, CancellationToken ct = default);

    Task DeleteAsync(User user, CancellationToken ct = default);

    Task<User?> RegisterFailedLoginAsync(
        Guid userId,
        int failureLimit,
        TimeSpan lockoutDuration,
        DateTimeOffset now,
        CancellationToken ct = default);

    Task ResetLoginFailuresAsync(Guid userId, DateTimeOffset now, CancellationToken ct = default);

    /// <summary>
    /// Clears the failure counter after a completed sign-in, unless the account
    /// is inactive, currently locked, or its security epoch
    /// (<see cref="User.TokenInvalidBefore"/>) changed after the factors were
    /// verified. Ordinary failure-counter updates do not reject the reset.
    /// </summary>
    Task<bool> TryResetLoginFailuresAsync(
        Guid userId,
        DateTimeOffset? expectedTokenInvalidBefore,
        DateTimeOffset now,
        CancellationToken ct = default);

    private static void RequireProvisioningCredentialId(Guid provisionedByCredentialId)
    {
        if (provisionedByCredentialId == Guid.Empty)
            throw new ArgumentException(
                "A provisioning credential id is required.",
                nameof(provisionedByCredentialId));
    }
}
