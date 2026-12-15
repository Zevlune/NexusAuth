namespace NexusAuth.Workbench.Api.Audit;

/// <summary>
/// Writes audit events to structured logs first, then persists the same redacted
/// event through an independent PostgreSQL connection.
/// </summary>
public sealed class WorkbenchLogAdministrativeAuditSink(
    ILoggerFactory loggerFactory,
    IWorkbenchAdministrativeAuditStore store) : IWorkbenchAdministrativeAuditSink
{
    private static readonly EventId AdministrativeWriteEvent =
        new(6100, "AdministrativeWrite");

    private readonly ILogger logger =
        loggerFactory.CreateLogger(WorkbenchAdministrativeAuditMiddleware.LoggerCategory);

    public Task WriteAsync(
        WorkbenchAdministrativeAuditEvent auditEvent,
        CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        logger.LogInformation(
            AdministrativeWriteEvent,
            "Administrative write. AuditId={AuditId} OccurredAt={OccurredAt} "
            + "AuditOutcome={AuditOutcome} AuditAction={AuditAction} "
            + "ActorId={ActorId} Authentication={Authentication} HttpMethod={HttpMethod} "
            + "StatusCode={StatusCode} TargetId={TargetId} CredentialId={CredentialId} "
            + "Route={Route} TraceId={TraceId}",
            auditEvent.Id,
            auditEvent.OccurredAt,
            auditEvent.AuditOutcome,
            auditEvent.AuditAction,
            auditEvent.ActorId,
            auditEvent.Authentication,
            auditEvent.HttpMethod,
            auditEvent.StatusCode,
            auditEvent.TargetId,
            auditEvent.CredentialId,
            auditEvent.Route,
            auditEvent.TraceId);
        return store.AddAsync(auditEvent, ct);
    }
}
