using NexusAuth.Application.Services.Scim;
using NexusAuth.Domain.Entities;
using NexusAuth.Domain.Repositories;
using Xunit;

namespace NexusAuth.Host.IntegrationTests;

public sealed class ScimServiceContractTests
{
    [Fact]
    public async Task Scim_authentication_returns_credential_id_and_records_use_without_full_update()
    {
        var credential = ScimServicePrincipalCredential.CreateWithToken(
            "idp-reader",
            "synthetic-scim-token",
            [ScimServicePrincipalCredential.ScopeRead]);
        var calls = new List<string>();
        var repository = HardeningProxy.Create<IScimServicePrincipalCredentialRepository>((method, _) =>
        {
            calls.Add(method.Name);
            return method.Name switch
            {
                nameof(IScimServicePrincipalCredentialRepository.FindByTokenHashAsync) =>
                    Task.FromResult<ScimServicePrincipalCredential?>(credential),
                nameof(IScimServicePrincipalCredentialRepository.RecordUseAsync) => Task.CompletedTask,
                _ => throw new NotSupportedException(method.Name),
            };
        });
        var service = new ScimCredentialService(repository);

        var authorization = await service.AuthenticateAsync(
            "synthetic-scim-token",
            ScimServicePrincipalCredential.ScopeRead);

        Assert.Equal(ScimCredentialValidationResult.Granted, authorization.Result);
        Assert.Equal(credential.Id, authorization.CredentialId);
        Assert.Contains(nameof(IScimServicePrincipalCredentialRepository.RecordUseAsync), calls);
        Assert.DoesNotContain(nameof(IScimServicePrincipalCredentialRepository.UpdateAsync), calls);
    }

    [Fact]
    public async Task Scim_authentication_does_not_record_use_when_the_scope_is_missing()
    {
        var credential = ScimServicePrincipalCredential.CreateWithToken(
            "idp-reader",
            "synthetic-scim-token",
            [ScimServicePrincipalCredential.ScopeRead]);
        var recorded = false;
        Task RecordUse()
        {
            recorded = true;
            return Task.CompletedTask;
        }
        var repository = HardeningProxy.Create<IScimServicePrincipalCredentialRepository>((method, _) =>
            method.Name switch
            {
                nameof(IScimServicePrincipalCredentialRepository.FindByTokenHashAsync) =>
                    Task.FromResult<ScimServicePrincipalCredential?>(credential),
                nameof(IScimServicePrincipalCredentialRepository.RecordUseAsync) =>
                    RecordUse(),
                _ => throw new NotSupportedException(method.Name),
            });
        var service = new ScimCredentialService(repository);

        var authorization = await service.AuthenticateAsync(
            "synthetic-scim-token",
            ScimServicePrincipalCredential.ScopeWrite);

        Assert.Equal(ScimCredentialValidationResult.InsufficientScope, authorization.Result);
        Assert.Null(authorization.CredentialId);
        Assert.Equal(credential.Id, authorization.DeniedCredentialId);
        Assert.False(recorded);
    }
}
