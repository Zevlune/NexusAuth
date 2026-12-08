namespace NexusAuth.Application.Services.Tokens;

/// <summary>
/// The token blacklist could not be read or updated. Callers must retry the
/// revocation request rather than reporting that the token was revoked.
/// </summary>
public sealed class TokenRevocationStorageException(string operation, Exception innerException)
    : Exception($"Token revocation storage {operation} failed. Retry the request.", innerException)
{
    public string Operation { get; } = operation;

    public bool IsRetryable => true;
}
