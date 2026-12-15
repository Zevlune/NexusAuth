namespace NexusAuth.Workbench.Api.Audit;

/// <summary>Optional filters for paged administrative audit queries.</summary>
public sealed record WorkbenchAdministrativeAuditQuery(
    string? AuditAction = null,
    Guid? ActorId = null,
    string? AuditOutcome = null,
    string? Authentication = null,
    DateTimeOffset? From = null,
    DateTimeOffset? To = null);
