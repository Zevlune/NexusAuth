using NexusAuth.Domain.AggregateRoots.ApiResources;
using NexusAuth.Shared.OAuth;
using Xunit;

namespace NexusAuth.Domain.Tests;

public sealed class ApiResourceAudienceTests
{
    public static IEnumerable<object[]> StandardScopes => OidcScopes.All.Select(scope => new object[] { scope });

    [Theory]
    [InlineData("orders read")]
    [InlineData(" orders.read")]
    [InlineData("订单.read")]
    [InlineData("orders\tread")]
    [InlineData("orders\"read")]
    [InlineData("orders\\read")]
    public void Audience_must_be_one_OAuth_scope_token(string audience)
    {
        var error = Assert.Throws<ArgumentException>(() => ApiResource.Create("orders", "Orders", audience));
        Assert.Equal("audience", error.ParamName);
    }

    [Theory]
    [MemberData(nameof(StandardScopes))]
    public void Resource_audiences_cannot_use_standard_identity_scopes(string scope)
    {
        Assert.Throws<ArgumentException>(() => ApiResource.Create("resource", "Resource", scope));

        var resource = ApiResource.Create("resource", "Resource", "orders.api");
        Assert.Throws<ArgumentException>(() => resource.Update(displayName: "Changed", audience: scope));
        Assert.Equal("orders.api", resource.Audience);
        Assert.Equal("Resource", resource.DisplayName);
    }

    [Fact]
    public void Resource_audience_is_immutable_after_creation()
    {
        var resource = ApiResource.Create("resource", "Resource", "orders.api");

        var exception = Assert.Throws<InvalidOperationException>(() =>
            resource.Update(displayName: "Changed", audience: "billing.api"));

        Assert.Contains("cannot be changed", exception.Message);
        Assert.Equal("orders.api", resource.Audience);
        Assert.Equal("Resource", resource.DisplayName);

        resource.Update(displayName: "Changed", audience: "orders.api");
        Assert.Equal("Changed", resource.DisplayName);
    }
}
