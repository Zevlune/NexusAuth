namespace NexusAuth.Workbench.Api.Audit;

/// <summary>
/// Redacted audit payload. Add only server-derived identifiers and operation metadata.
/// </summary>
public sealed record WorkbenchAdministrativeAuditEvent(
    Guid Id,
    DateTimeOffset OccurredAt,
    string AuditOutcome,
    string AuditAction,
    string ActorId,
    string Authentication,
    string HttpMethod,
    int StatusCode,
    string TargetId,
    string CredentialId,
    string Route,
    string TraceId,
    string Changes = "");
