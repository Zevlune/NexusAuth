using Luck.Framework.Infrastructure.DependencyInjectionModule;
using System.Security.Claims;

namespace NexusAuth.Application.Services.Tokens;

/// <summary>
/// Rechecks mutable client and resource authorization after JWT validation.
/// The supplied principal must come from an already verified access token.
/// </summary>
public interface IAccessTokenGrantStateValidator : IScopedDependency
{
    Task<bool> IsActiveAsync(ClaimsPrincipal principal, CancellationToken ct = default);
}
