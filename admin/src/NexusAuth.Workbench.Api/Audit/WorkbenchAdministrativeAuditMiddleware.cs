using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Controllers;
using NexusAuth.Persistence;
using NexusAuth.Workbench.Api.Authentication;
using NexusAuth.Workbench.Api.Authorization;
using NexusAuth.Workbench.Api.Controllers;

namespace NexusAuth.Workbench.Api.Audit;

/// <summary>
/// Emits a structured, redacted administrative audit event for every controller write.
/// Request and response bodies, query strings, headers, and user-entered values are
/// intentionally never read or logged.
/// </summary>
public sealed class WorkbenchAdministrativeAuditMiddleware
{
    /// <summary>Dedicated logger category for audit routing and retention.</summary>
    public const string LoggerCategory = "NexusAuth.Workbench.AdministrativeAudit";

    private readonly RequestDelegate next;
    private readonly ILogger<WorkbenchAdministrativeAuditMiddleware> logger;
    private readonly TimeProvider timeProvider;

    public WorkbenchAdministrativeAuditMiddleware(
        RequestDelegate next,
        ILogger<WorkbenchAdministrativeAuditMiddleware> logger,
        TimeProvider timeProvider)
    {
        this.next = next ?? throw new ArgumentNullException(nameof(next));
        this.logger = logger ?? throw new ArgumentNullException(nameof(logger));
        this.timeProvider = timeProvider ?? throw new ArgumentNullException(nameof(timeProvider));
    }

    public async Task InvokeAsync(
        HttpContext context,
        IWorkbenchAdministrativeAuditSink sink)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(sink);

        var action = context.GetEndpoint()?
            .Metadata.GetMetadata<ControllerActionDescriptor>();
        if (action is null || !IsWriteMethod(context.Request.Method))
        {
            await next(context);
            return;
        }

        using var changes = new AdministrativeChanges(context.RequestServices.GetRequiredService<Persistence.DbContext>());
        Exception? failure = null;
        try
        {
            await next(context);
        }
        catch (Exception exception)
        {
            failure = exception;
            throw;
        }
        finally
        {
            var auditEvent = CreateAuditEvent(
                context,
                action,
                changes,
                failure,
                timeProvider.GetUtcNow());
            try
            {
                await sink.WriteAsync(auditEvent, CancellationToken.None);
            }
            catch (Exception exception)
            {
                // Audit transport failures must not alter the operation's response
                // or hide the original controller exception.
                logger.LogError(
                    "Administrative audit sink failed. AuditAction={AuditAction} "
                    + "TraceId={TraceId} FailureType={FailureType}",
                    auditEvent.AuditAction,
                    auditEvent.TraceId,
                    exception.GetType().Name);
            }
        }
    }

    private static WorkbenchAdministrativeAuditEvent CreateAuditEvent(
        HttpContext context,
        ControllerActionDescriptor action,
        AdministrativeChanges changes,
        Exception? failure,
        DateTimeOffset occurredAt)
    {
        var statusCode = failure is not null
            ? StatusCodes.Status500InternalServerError
            : context.Response.StatusCode;
        var outcome = failure is not null
            ? "Faulted"
            : statusCode switch
            {
                >= 200 and < 300 => "Succeeded",
                StatusCodes.Status401Unauthorized
                    or StatusCodes.Status403Forbidden => "Denied",
                _ => "Failed",
            };

        var succeeded = outcome == "Succeeded";
        var revocation = (action.ControllerTypeInfo.AsType(), action.MethodInfo.Name, statusCode) switch
        {
            (var type, nameof(ScimCredentialsController.Revoke), StatusCodes.Status204NoContent)
                when type == typeof(ScimCredentialsController) => "ScimServicePrincipalCredential.RevocationConfirmed",
            (var type, nameof(OpenApiCredentialsController.Revoke), StatusCodes.Status204NoContent)
                when type == typeof(OpenApiCredentialsController) => "OpenApiCredential.RevocationConfirmed",
            _ => null,
        };
        var confirmedCredentialId = revocation is not null
            && Guid.TryParse(context.Request.RouteValues.GetValueOrDefault("id")?.ToString(), out var credentialId)
                ? credentialId : (Guid?)null;
        return new WorkbenchAdministrativeAuditEvent(
            Guid.NewGuid(),
            occurredAt,
            outcome,
            $"{action.ControllerName}.{action.ActionName}",
            ReadActorId(context.User),
            ReadAuthentication(context),
            context.Request.Method,
            statusCode,
            ReadGuidRouteValue(context, "id", succeeded ? changes.TargetId : null),
            ReadGuidRouteValue(context, "credentialId", confirmedCredentialId ?? (succeeded ? changes.CredentialId : null)),
            action.AttributeRouteInfo?.Template ?? string.Empty,
            context.TraceIdentifier,
            confirmedCredentialId.HasValue ? revocation! : succeeded ? changes.Summary : string.Empty);
    }

    private static string ReadActorId(ClaimsPrincipal user) =>
        WorkbenchUserClaimReader.TryGetUserSubject(user, out var subject)
        && Guid.TryParse(subject, out var userId)
            ? userId.ToString("D")
            : "anonymous";

    private static string ReadAuthentication(HttpContext context)
    {
        var identities = context.User.Identities
            .Where(identity => identity.IsAuthenticated)
            .ToArray();
        if (identities.Any(identity => string.Equals(
                identity.AuthenticationType,
                WorkbenchAuthenticationDefaults.BearerScheme,
                StringComparison.Ordinal)))
        {
            return "Bearer";
        }

        if (identities.Any(identity => string.Equals(
                identity.AuthenticationType,
                WorkbenchAuthenticationDefaults.CookieScheme,
                StringComparison.Ordinal)))
        {
            return "Cookie";
        }

        return identities.Length == 0 ? "Anonymous" : "Unknown";
    }

    private static string ReadGuidRouteValue(HttpContext context, string key, Guid? fallback) =>
        Guid.TryParse(context.Request.RouteValues.GetValueOrDefault(key)?.ToString(), out var id)
            ? id.ToString("D")
            : fallback?.ToString("D") ?? "none";

    private static bool IsWriteMethod(string method) =>
        HttpMethods.IsPost(method)
        || HttpMethods.IsPut(method)
        || HttpMethods.IsPatch(method)
        || HttpMethods.IsDelete(method);
}
