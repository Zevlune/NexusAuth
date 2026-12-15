using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace NexusAuth.Extension;

/// <summary>Applies the SDK's Origin/Referer check to Cookie-authenticated writes.</summary>
public static class NexusAuthBrowserWriteProtectionExtensions
{
    /// <summary>
    /// Rejects unsafe Cookie-authenticated requests without matching Origin/Referer
    /// evidence. Bearer requests and safe methods are left unchanged.
    /// </summary>
    public static IApplicationBuilder UseNexusAuthBrowserWriteProtection(
        this IApplicationBuilder app)
    {
        ArgumentNullException.ThrowIfNull(app);
        return app.Use(async (context, next) =>
        {
            var validator = context.RequestServices
                .GetRequiredService<INexusAuthBrowserRequestValidator>();
            if (validator.IsAllowed(context))
            {
                await next(context);
                return;
            }

            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            await context.Response.WriteAsJsonAsync(
                new { error = "invalid_request_origin" },
                context.RequestAborted);
        });
    }
}
