using Microsoft.AspNetCore.Mvc.Controllers;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.AspNetCore.Mvc.Infrastructure;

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

        var action = ((ControllerActionDescriptor)context.ActionDescriptor).ActionName;
        var logger = http.RequestServices.GetRequiredService<ILogger<ScimWriteAuditAttribute>>();
        var status = StatusCodes.Status500InternalServerError;
        try
        {
            var result = await next();
            if (result.Exception is null || result.ExceptionHandled)
                status = (result.Result as IStatusCodeActionResult)?.StatusCode ?? http.Response.StatusCode;
        }
        finally
        {
            context.ActionArguments.TryGetValue("id", out var routeId);
            var targetId = http.Items[CreatedUserKey] as Guid? ?? routeId as Guid?;
            logger.LogInformation(new EventId(6101, "ScimWrite"),
                "SCIM write. Action={Action} CredentialId={CredentialId} TargetId={TargetId} StatusCode={StatusCode} TraceId={TraceId}",
                action, credentialId, targetId, status, http.TraceIdentifier);
        }
    }
}
