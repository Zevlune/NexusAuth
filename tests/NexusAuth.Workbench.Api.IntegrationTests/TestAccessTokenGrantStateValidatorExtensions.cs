using Microsoft.Extensions.DependencyInjection;
using NexusAuth.Application.Services.Tokens;

namespace NexusAuth.Workbench.Api.IntegrationTests;

internal static class TestAccessTokenGrantStateValidatorExtensions
{
    public static IServiceCollection AddTestAccessTokenGrantStateValidator(
        this IServiceCollection services,
        bool active = true)
    {
        services.AddScoped<IAccessTokenGrantStateValidator>(_ =>
            RecordingDispatchProxy.Create<IAccessTokenGrantStateValidator>((_, _) => active));
        return services;
    }
}
