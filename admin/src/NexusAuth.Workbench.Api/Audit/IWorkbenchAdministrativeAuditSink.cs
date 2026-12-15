namespace NexusAuth.Workbench.Api.Audit;

/// <summary>Persists redacted administrative write audit events.</summary>
public interface IWorkbenchAdministrativeAuditSink
{
    /// <summary>Writes one completed administrative write audit event.</summary>
    Task WriteAsync(
        WorkbenchAdministrativeAuditEvent auditEvent,
        CancellationToken ct = default);
}
