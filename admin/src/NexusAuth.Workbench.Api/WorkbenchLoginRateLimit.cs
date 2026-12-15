using System.Threading.RateLimiting;
using NexusAuth.Extension;

namespace NexusAuth.Workbench.Api;

/// <summary>
/// Per-client limit for starting anonymous Workbench logins. The partition is
/// the connection address after trusted forwarded headers were applied, so
/// the shipped compose files route the Dashboard nginx through a dedicated,
/// trusted proxy network; otherwise every browser shares nginx's address.
/// </summary>
public static class WorkbenchLoginRateLimit
{
    public const string PolicyName = "workbench-login";
    public const int PermitLimit = 20;
    public static readonly TimeSpan Window = TimeSpan.FromMinutes(1);

    public static RateLimitPartition<string> GetPartition(HttpContext context) =>
        RateLimitPartition.GetFixedWindowLimiter(
            NexusAuthSourcePartition.GetKey(context.Connection.RemoteIpAddress),
            _ => new FixedWindowRateLimiterOptions
            {
                AutoReplenishment = true,
                PermitLimit = PermitLimit,
                QueueLimit = 0,
                QueueProcessingOrder = QueueProcessingOrder.OldestFirst,
                Window = Window,
            });

    /// <summary>Delegates to the SDK's shared source partition policy.</summary>
    public static string PartitionKey(System.Net.IPAddress? address) =>
        NexusAuthSourcePartition.GetKey(address);
}
