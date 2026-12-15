using Luck.Framework.Infrastructure.DependencyInjectionModule;
using NexusAuth.Application;

namespace NexusAuth.Workbench.Api.Audit;

/// <summary>Append-only store for redacted administrative write audit events.</summary>
public interface IWorkbenchAdministrativeAuditStore : IScopedDependency
{
    Task AddAsync(
        WorkbenchAdministrativeAuditEvent auditEvent,
        CancellationToken ct = default);

    Task<PagedResult<WorkbenchAdministrativeAuditLogDto>> GetPagedAsync(
        WorkbenchAdministrativeAuditQuery query,
        int page,
        int pageSize,
        CancellationToken ct = default);
}
