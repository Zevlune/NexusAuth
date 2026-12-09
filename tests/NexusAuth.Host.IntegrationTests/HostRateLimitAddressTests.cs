using NexusAuth.Host.Authentication;
using Xunit;

namespace NexusAuth.Host.IntegrationTests;

public sealed class HostRateLimitAddressTests
{
    [Fact]
    public void Addresses_in_the_same_ipv6_64_share_a_partition()
    {
        var first = HostRateLimitAddress.Normalize("2001:db8:12:34:aaaa:bbbb:cccc:dddd");
        var second = HostRateLimitAddress.Normalize("2001:db8:12:34:ffff:eeee:dddd:cccc");

        Assert.Equal("2001:db8:12:34::/64", first);
        Assert.Equal(first, second);
    }

    [Fact]
    public void Addresses_in_different_ipv6_64_prefixes_use_different_partitions()
    {
        var first = HostRateLimitAddress.Normalize("2001:db8:12:34::1");
        var second = HostRateLimitAddress.Normalize("2001:db8:12:35::1");

        Assert.NotEqual(first, second);
    }

    [Theory]
    [InlineData("203.0.113.7", "203.0.113.7")]
    [InlineData("::ffff:203.0.113.7", "203.0.113.7")]
    public void Ipv4_and_mapped_ipv4_use_the_ipv4_partition(string address, string expected)
    {
        Assert.Equal(expected, HostRateLimitAddress.Normalize(address));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not-an-ip")]
    public void Missing_or_invalid_addresses_are_safe(string? address)
    {
        Assert.Equal(HostRateLimitAddress.Unknown, HostRateLimitAddress.Normalize(address));
    }
}
