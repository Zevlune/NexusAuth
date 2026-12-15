using System.Security.Cryptography;
using System.Text;

namespace NexusAuth.Application.Users;

/// <summary>
/// A deterministic, non-secret fingerprint of the enabled TOTP credentials.
/// Enrollment authorizations use it to fail closed when the factor set changes.
/// </summary>
public static class TotpFactorState
{
    public static string Capture(IEnumerable<TotpCredentialSummary> credentials)
    {
        ArgumentNullException.ThrowIfNull(credentials);
        return Capture(credentials.Where(credential => credential.IsEnabled).Select(credential => credential.Id));
    }

    public static string Capture(IEnumerable<Guid> enabledCredentialIds)
    {
        ArgumentNullException.ThrowIfNull(enabledCredentialIds);
        var ids = enabledCredentialIds
            .Where(id => id != Guid.Empty)
            .Distinct()
            .Order()
            .Select(id => id.ToString("N"));
        var material = "v1|enabled-totp|" + string.Join(",", ids);
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(material)));
    }
}
