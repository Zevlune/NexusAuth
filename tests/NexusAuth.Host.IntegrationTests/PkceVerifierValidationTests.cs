using System.Security.Cryptography;
using Microsoft.Extensions.Logging.Abstractions;
using NexusAuth.Application.Clients;
using NexusAuth.Application.Services.Authorization;
using NexusAuth.Domain.AggregateRoots.Users;
using NexusAuth.Domain.Entities;
using NexusAuth.Domain.Repositories;
using NexusAuth.Shared.OAuth;
using Xunit;

namespace NexusAuth.Host.IntegrationTests;

public sealed class PkceVerifierValidationTests
{
    private const string ClientId = "pkce-client";
    private const string RedirectUri = "https://client.example/callback";

    [Theory]
    [InlineData(42)]
    [InlineData(129)]
    public async Task Verifier_outside_rfc_length_bounds_is_rejected_before_consumption(int length)
    {
        var verifier = new string('a', length);

        var result = await ExchangeAsync(verifier);

        Assert.False(result.Result.IsSuccess);
        Assert.Equal("PKCE verification failed.", result.Result.Error);
        Assert.Equal(0, result.Consumed);
    }

    [Theory]
    [InlineData(' ')]
    [InlineData('!')]
    [InlineData('\u00e9')]
    public async Task Verifier_with_a_character_outside_unreserved_ascii_is_rejected(char invalidCharacter)
    {
        var verifier = new string('a', 42) + invalidCharacter;

        var result = await ExchangeAsync(verifier);

        Assert.False(result.Result.IsSuccess);
        Assert.Equal("PKCE verification failed.", result.Result.Error);
        Assert.Equal(0, result.Consumed);
    }

    [Theory]
    [InlineData(43)]
    [InlineData(128)]
    public async Task Verifier_at_rfc_length_boundary_is_accepted(int length)
    {
        var verifier = CreateAllowedVerifier(length);

        var result = await ExchangeAsync(verifier);

        Assert.True(result.Result.IsSuccess);
        Assert.Equal(1, result.Consumed);
    }

    private static async Task<(AuthorizationCodeResult Result, int Consumed)> ExchangeAsync(string verifier)
    {
        var code = AuthorizationCode.Create(
            ClientId,
            User.Create($"pkce-{Guid.NewGuid():N}", "Test-password-123!", "PKCE Test User").Id,
            RedirectUri,
            OidcScopes.OpenId,
            CreateChallenge(verifier),
            PkceMethods.S256);
        var consumed = 0;
        var codes = HardeningProxy.Create<IAuthorizationCodeRepository>((method, _) => method.Name switch
        {
            nameof(IAuthorizationCodeRepository.FindByCodeAsync) => code.Entity,
            nameof(IAuthorizationCodeRepository.ConsumeAsync) => Consume(),
            _ => null,
        });
        var clients = HardeningProxy.Create<IClientService>((method, args) => method.Name switch
        {
            nameof(IClientService.ValidateClientForAuthorizationAsync) => ClientValidationResult.Success(),
            nameof(IClientService.ValidateScopesAsync) => ScopeValidationResult.Success((string)args![1]!),
            _ => null,
        });
        var service = new AuthorizationService(
            codes,
            clients,
            new TestSecurityPolicy().Service,
            NullLogger<AuthorizationService>.Instance);

        return (await service.ValidateAndConsumeCodeAsync(code.RawCode, ClientId, RedirectUri, verifier), consumed);

        object Consume()
        {
            consumed++;
            return code.Entity;
        }
    }

    private static string CreateAllowedVerifier(int length)
    {
        const string allowed = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~";
        return string.Concat(Enumerable.Range(0, length).Select(index => allowed[index % allowed.Length]));
    }

    private static string CreateChallenge(string verifier) =>
        Convert.ToBase64String(SHA256.HashData(System.Text.Encoding.ASCII.GetBytes(verifier)))
            .Replace('+', '-')
            .Replace('/', '_')
            .TrimEnd('=');
}
