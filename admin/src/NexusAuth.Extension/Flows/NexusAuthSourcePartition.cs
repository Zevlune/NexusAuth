using System.Net;
using System.Net.Sockets;

namespace NexusAuth.Extension;

/// <summary>
/// Normalizes anonymous request sources for login-rate and pending-flow quotas.
/// IPv4-mapped addresses collapse to IPv4, while IPv6 clients share their /64.
/// </summary>
public static class NexusAuthSourcePartition
{
    /// <summary>Partition used when the request has no remote address.</summary>
    public const string Unknown = "unknown";

    /// <summary>Returns the normalized quota partition for a remote address.</summary>
    public static string GetKey(IPAddress? address)
    {
        if (address is null)
            return Unknown;
        if (address.IsIPv4MappedToIPv6)
            address = address.MapToIPv4();
        if (address.AddressFamily != AddressFamily.InterNetworkV6)
            return address.ToString();

        Span<byte> bytes = stackalloc byte[16];
        address.TryWriteBytes(bytes, out _);
        bytes[8..].Clear();
        return new IPAddress(bytes).ToString() + "/64";
    }
}
