using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.Options;
using NexusAuth.Application.Services.Tokens;
using NexusAuth.Extension;

namespace NexusAuth.Workbench.Api.Authentication.Events;

/// <summary>在 SDK 的 Access Token 与客户端校验之后，追加 Workbench 的用户撤销状态检查。</summary>
public sealed class WorkbenchJwtBearerEvents(
    IOptions<NexusAuthClientOptions> clientOptions,
    IUserTokenValidator tokenValidator,
    IAccessTokenGrantStateValidator grantStateValidator) : NexusAuthJwtBearerEvents(clientOptions)
{
    // JWT 尚未过期也要检查用户、客户端、资源和当前授权状态的持久化撤销结果。
    protected override async Task<bool> IsActiveAsync(TokenValidatedContext context)
    {
        var ct = context.HttpContext.RequestAborted;
        return await tokenValidator.IsActiveAsync(context.Principal!, ct)
            && await grantStateValidator.IsActiveAsync(context.Principal!, ct);
    }
}
