namespace NexusAuth.Extension;

/// <summary>Limits the lifetime and number of pending OpenID Connect login flows.</summary>
public sealed class OpenIdConnectFlowStateOptions
{
    /// <summary>Storage provider; must be InMemory or Redis.</summary>
    public string Provider { get; set; } = "InMemory";

    /// <summary>Maximum lifetime of a pending flow; defaults to ten minutes.</summary>
    public TimeSpan Lifetime { get; set; } = TimeSpan.FromMinutes(10);

    /// <summary>Maximum number of pending flows; defaults to ten thousand.</summary>
    public int Capacity { get; set; } = 10_000;

    /// <summary>
    /// Maximum pending flows from one normalized source partition. Sources without
    /// a remote address share the <c>unknown</c> partition.
    /// </summary>
    public int PerSourceCapacity { get; set; } = 100;
}
