using Microsoft.AspNetCore.Mvc.Controllers;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.AspNetCore.Mvc.Infrastructure;
using Microsoft.EntityFrameworkCore;
using NexusAuth.Persistence;

namespace NexusAuth.Host.Filters;

[AttributeUsage(AttributeTargets.Class)]
public sealed class ScimWriteAuditAttribute : ActionFilterAttribute
{
    internal static readonly object CreatedUserKey = new();

    public override async Task OnActionExecutionAsync(ActionExecutingContext context, ActionExecutionDelegate next)
    {
        var http = context.HttpContext;
        var method = http.Request.Method;
        if (HttpMethods.IsGet(method) || HttpMethods.IsHead(method)
            || http.Items[ScimAuthorizeAttribute.CredentialIdItemKey] is not Guid credentialId)
        {
            await next();
            return;
        }

        var db = http.RequestServices.GetRequiredService<Persistence.DbContext>();
        using var changes = new AdministrativeChanges(db);
        var status = StatusCodes.Status500InternalServerError;
        try
        {
            var result = await next();
            if (result.Exception is null || result.ExceptionHandled)
                status = (result.Result as IStatusCodeActionResult)?.StatusCode ?? http.Response.StatusCode;
        }
        finally
        {
            await WriteAsync(context, status, credentialId,
                status is >= 200 and < 300 ? changes.Summary : changes.CommittedSummary);
        }
    }

    internal static async Task WriteAsync(FilterContext context, int status, Guid? credentialId, string summary)
    {
        var http = context.HttpContext;
        var method = http.Request.Method;
        var descriptor = (ControllerActionDescriptor)context.ActionDescriptor;
        var action = descriptor.ActionName;
        var targetId = http.Items[CreatedUserKey] as Guid?;
        if (Guid.TryParse(http.Request.RouteValues["id"]?.ToString(), out var routeId))
            targetId ??= routeId;
        var logger = http.RequestServices.GetRequiredService<ILogger<ScimWriteAuditAttribute>>();
        logger.LogInformation(new EventId(6101, "ScimWrite"),
            "SCIM write. Action={Action} CredentialId={CredentialId} TargetId={TargetId} StatusCode={StatusCode} TraceId={TraceId}",
            action, credentialId, targetId, status, http.TraceIdentifier);
        try
        {
            var db = http.RequestServices.GetRequiredService<Persistence.DbContext>();
            var outcome = status switch
            {
                >= 200 and < 300 => "Succeeded",
                401 or 403 => "Denied",
                >= 500 => "Faulted",
                _ => "Failed"
            };
            await db.Database.ExecuteSqlInterpolatedAsync($"""
                INSERT INTO nexusauth.administrative_audit_logs
                    (id, occurred_at, audit_outcome, audit_action, authentication,
                     http_method, status_code, target_id, credential_id, route, trace_id, changes)
                VALUES ({Guid.NewGuid()}, now(), {outcome}, {"Scim." + action}, 'SCIM',
                        {method}, {status}, {targetId}, {credentialId}, {descriptor.AttributeRouteInfo?.Template ?? ""},
                        left({http.TraceIdentifier}, 128), left({summary}, 2048))
                """, CancellationToken.None);
        }
        catch (Exception ex)
        {
            http.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger("NexusAuth.ScimAudit")
                .LogError("SCIM audit persistence failed. TraceId={TraceId} FailureType={FailureType}",
                    http.TraceIdentifier, ex.GetType().Name);
        }
    }
}
