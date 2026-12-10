using System.Security.Claims;

namespace NexusAuth.Workbench.Api.Authorization;

internal static class WorkbenchUserClaimReader
{
    private const string SubjectClaim = "sub";
    private const string ClientIdClaim = "client_id";

    /// <summary>
    /// Reads the single claim that represents a Workbench user. Cookie principals only
    /// contain NameIdentifier, while bearer principals retain the original sub claim.
    /// </summary>
    public static bool TryGetUserSubject(ClaimsPrincipal principal, out string subject)
    {
        var subjects = principal.FindAll(SubjectClaim).ToArray();
        if (subjects.Length > 1)
        {
            subject = string.Empty;
            return false;
        }

        if (subjects.Length == 1)
        {
            subject = subjects[0].Value;
        }
        else
        {
            var nameIdentifiers = principal.FindAll(ClaimTypes.NameIdentifier).ToArray();
            if (nameIdentifiers.Length != 1)
            {
                subject = string.Empty;
                return false;
            }

            subject = nameIdentifiers[0].Value;
        }

        var clientIds = principal.FindAll(ClientIdClaim).ToArray();
        if (clientIds.Length > 1)
        {
            subject = string.Empty;
            return false;
        }

        return clientIds.Length == 0
            ? !string.IsNullOrWhiteSpace(subject)
            : HasUsableSubject(subject, clientIds[0].Value);
    }

    private static bool HasUsableSubject(string subject, string clientId)
    {
        if (string.IsNullOrWhiteSpace(subject) || string.IsNullOrWhiteSpace(clientId))
            return false;

        // TokenService uses sub=client_id for machine tokens. GUID comparison is
        // format-insensitive so braces, compact form, whitespace, and case cannot collide
        // with a user token whose client_id is a different GUID.
        return !(Guid.TryParse(subject, out var subjectId)
            && Guid.TryParse(clientId, out var clientGuid)
            && subjectId == clientGuid);
    }
}
