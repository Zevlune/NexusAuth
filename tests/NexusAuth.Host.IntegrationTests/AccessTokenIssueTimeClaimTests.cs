using System.IdentityModel.Tokens.Jwt;
using NexusAuth.Application.Services.Tokens;
using NexusAuth.Domain.AggregateRoots.Users;
using Xunit;

namespace NexusAuth.Host.IntegrationTests;

public sealed class AccessTokenIssueTimeClaimTests
{
    [Fact]
    public async Task Access_tokens_carry_consistent_second_and_microsecond_issue_times()
    {
        using var harness = new InMemoryTokenServiceHarness();
        var user = User.Create($"issued-at-{Guid.NewGuid():N}", "Test-password-123!", "Issued At");
        harness.Add(user);

        var token = await harness.Service.IssueAccessTokenAsync(
            "issued-at-client",
            "openid",
            userId: user.Id);
        var jwt = new JwtSecurityTokenHandler().ReadJwtToken(token);
        var seconds = long.Parse(
            jwt.Claims.Single(claim => claim.Type == JwtRegisteredClaimNames.Iat).Value,
            System.Globalization.CultureInfo.InvariantCulture);
        var microseconds = long.Parse(
            jwt.Claims.Single(claim => claim.Type == AccessTokenGrantStateValidator.IssuedAtMicrosecondsClaim).Value,
            System.Globalization.CultureInfo.InvariantCulture);

        Assert.Equal(seconds, microseconds / 1_000_000);
    }
}
