using Microsoft.AspNetCore.Mvc;
using NexusAuth.Application;
using NexusAuth.Workbench.Api.Audit;
using NexusAuth.Workbench.Api.Filters;

namespace NexusAuth.Workbench.Api.Controllers;

[ApiController]
[WorkbenchApiResult]
[Route("api/administrative-audits")]
public sealed class AdministrativeAuditsController(
    IWorkbenchAdministrativeAuditStore auditStore) : ControllerBase
{
    [HttpGet]
    public Task<PagedResult<WorkbenchAdministrativeAuditLogDto>> GetPaged(
        [FromQuery] string? auditAction,
        [FromQuery] Guid? actorId,
        [FromQuery] string? auditOutcome,
        [FromQuery] string? authentication,
        [FromQuery] DateTimeOffset? from,
        [FromQuery] DateTimeOffset? to,
        [FromQuery] int page = 1,
        [FromQuery] int pageSize = 10,
        CancellationToken ct = default)
    {
        if (from is { } start && to is { } end && start > end)
            throw new ArgumentException("The audit time range is invalid.");

        var normalizedPage = Math.Max(1, page);
        var normalizedPageSize = pageSize <= 0 ? 10 : Math.Min(pageSize, 100);
        var query = new WorkbenchAdministrativeAuditQuery(
            auditAction,
            actorId,
            auditOutcome,
            authentication,
            from,
            to);
        return auditStore.GetPagedAsync(
            query,
            normalizedPage,
            normalizedPageSize,
            ct);
    }
}
