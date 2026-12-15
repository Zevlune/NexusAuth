using Luck.Framework.Infrastructure.DependencyInjectionModule;

namespace NexusAuth.Application.Services.Scim;

public interface IScimUserService : IScopedDependency
{
    Task<ScimUser?> FindAsync(Guid credentialId, Guid id, CancellationToken ct = default);
    Task<ScimUserList> ListAsync(Guid credentialId, string? filter, int startIndex, int count, CancellationToken ct = default);
    Task<ScimUser> CreateAsync(Guid credentialId, ScimUserInput input, CancellationToken ct = default);
    Task<ScimUser?> ReplaceAsync(Guid credentialId, Guid id, ScimUserInput input, string? expectedVersion, CancellationToken ct = default);
    Task<ScimUser?> PatchAsync(Guid credentialId, Guid id, IReadOnlyList<ScimPatchOperation> operations, string? expectedVersion, CancellationToken ct = default);
    Task<bool> DeleteAsync(Guid credentialId, Guid id, string? expectedVersion, CancellationToken ct = default);
}
