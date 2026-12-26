namespace NexusAuth.Workbench.Api.Audit;

/// <summary>Redacted administrative write audit record returned by the query API.</summary>
public sealed record WorkbenchAdministrativeAuditLogDto(
    Guid Id,
    DateTimeOffset OccurredAt,
    string AuditOutcome,
    string AuditAction,
    Guid? ActorId,
    string Authentication,
    string HttpMethod,
    int StatusCode,
    Guid? TargetId,
    Guid? CredentialId,
    string Route,
    string TraceId,
    string Changes = "");
