using System.Net;
using System.Net.Sockets;

namespace NexusAuth.Host.Authentication;

/// <summary>
/// Normalizes the client address used only for Host authentication rate-limit
/// partitions. Audit values and trusted-proxy handling remain unchanged.
/// </summary>
public static class HostRateLimitAddress
{
    public const string Unknown = "unknown";

    public static string Normalize(string? address)
    {
        if (!IPAddress.TryParse(address, out var parsed))
            return Unknown;

        if (parsed.IsIPv4MappedToIPv6)
            parsed = parsed.MapToIPv4();

        if (parsed.AddressFamily == AddressFamily.InterNetwork)
            return parsed.ToString();

        if (parsed.AddressFamily != AddressFamily.InterNetworkV6)
            return Unknown;

        Span<byte> bytes = stackalloc byte[16];
        if (!parsed.TryWriteBytes(bytes, out var bytesWritten) || bytesWritten != bytes.Length)
            return Unknown;

        bytes[8..].Clear();
        return new IPAddress(bytes) + "/64";
    }
}
