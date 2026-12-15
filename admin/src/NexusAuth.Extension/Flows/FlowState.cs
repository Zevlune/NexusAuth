namespace NexusAuth.Extension;

/// <summary>Stores the one-time evidence for a pending login flow.</summary>
public sealed record FlowState(
    string BrowserBinding,
    string? CodeVerifier = null,
    string? Nonce = null,
    string? SourceKey = null);
