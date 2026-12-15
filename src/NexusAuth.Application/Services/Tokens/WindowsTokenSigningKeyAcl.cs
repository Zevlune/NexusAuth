using System.Runtime.CompilerServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;

[assembly: InternalsVisibleTo("NexusAuth.Host.IntegrationTests")]

namespace NexusAuth.Application.Services.Tokens;

internal enum TokenSigningAclObjectKind
{
    File,
    Directory,
}

[Flags]
internal enum TokenSigningAclRights : uint
{
    // Mirrors FILE_*_ACCESS rights so the policy can be verified on non-Windows test hosts.
    None = 0,
    ReadDataOrListDirectory = 0x00000001,
    WriteDataOrCreateFile = 0x00000002,
    AppendDataOrCreateDirectory = 0x00000004,
    ReadExtendedAttributes = 0x00000008,
    WriteExtendedAttributes = 0x00000010,
    ExecuteOrTraverse = 0x00000020,
    DeleteSubdirectoriesAndFiles = 0x00000040,
    ReadAttributes = 0x00000080,
    WriteAttributes = 0x00000100,
    Delete = 0x00010000,
    ReadPermissions = 0x00020000,
    ChangePermissions = 0x00040000,
    TakeOwnership = 0x00080000,
    Synchronize = 0x00100000,
    Read = ReadDataOrListDirectory
        | ReadExtendedAttributes
        | ReadAttributes
        | ReadPermissions,
    Modify = Read
        | WriteDataOrCreateFile
        | AppendDataOrCreateDirectory
        | WriteExtendedAttributes
        | ExecuteOrTraverse
        | WriteAttributes
        | Delete,
    FullControl = Modify
        | DeleteSubdirectoriesAndFiles
        | ChangePermissions
        | TakeOwnership
        | Synchronize,
}

[Flags]
internal enum TokenSigningAclInheritance
{
    None = 0,
    ContainerInherit = 1,
    ObjectInherit = 2,
}

[Flags]
internal enum TokenSigningAclPropagation
{
    None = 0,
    NoPropagateInherit = 1,
    InheritOnly = 2,
}

internal sealed record TokenSigningAclRule(
    string Sid,
    bool IsInherited,
    bool IsAllow,
    TokenSigningAclRights Rights,
    TokenSigningAclInheritance InheritanceFlags,
    TokenSigningAclPropagation PropagationFlags)
{
    public bool AppliesToSelf => !PropagationFlags.HasFlag(TokenSigningAclPropagation.InheritOnly);
}

internal sealed record TokenSigningAclSnapshot(
    TokenSigningAclObjectKind Kind,
    string? OwnerSid,
    bool AreAccessRulesProtected,
    IReadOnlyList<TokenSigningAclRule> Rules);

internal enum TokenSigningAclIssueCode
{
    AclInspectionFailed,
    AclNotProtected,
    InheritedRule,
    ExplicitDenyRule,
    UnexpectedOwner,
    UnexpectedAllowIdentity,
    UnexpectedInheritance,
    ServiceLacksReadAccess,
    AdministratorsLackFullControl,
    LocalSystemLacksFullControl,
}

internal sealed record TokenSigningAclIssue(
    TokenSigningAclIssueCode Code,
    string? Sid,
    string Detail);

internal static class TokenSigningAclPolicy
{
    public const string LocalSystemSid = "S-1-5-18";
    public const string AdministratorsSid = "S-1-5-32-544";
    public const TokenSigningAclRights ServiceRights = TokenSigningAclRights.Modify;
    public const TokenSigningAclRights PrivilegedRights = TokenSigningAclRights.FullControl;

    public static IReadOnlyList<TokenSigningAclRule> CreateRules(
        string serviceSid,
        TokenSigningAclObjectKind kind)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(serviceSid);

        var inheritanceFlags = kind == TokenSigningAclObjectKind.Directory
            ? TokenSigningAclInheritance.ContainerInherit | TokenSigningAclInheritance.ObjectInherit
            : TokenSigningAclInheritance.None;
        var rules = new[]
        {
            new TokenSigningAclRule(
                serviceSid,
                IsInherited: false,
                IsAllow: true,
                ServiceRights,
                inheritanceFlags,
                TokenSigningAclPropagation.None),
            new TokenSigningAclRule(
                LocalSystemSid,
                IsInherited: false,
                IsAllow: true,
                PrivilegedRights,
                inheritanceFlags,
                TokenSigningAclPropagation.None),
            new TokenSigningAclRule(
                AdministratorsSid,
                IsInherited: false,
                IsAllow: true,
                PrivilegedRights,
                inheritanceFlags,
                TokenSigningAclPropagation.None),
        };

        return rules
            .GroupBy(rule => rule.Sid, StringComparer.OrdinalIgnoreCase)
            .Select(group => group
                .OrderByDescending(rule => (int)rule.Rights)
                .First())
            .ToArray();
    }

    public static TokenSigningAclSnapshot CreateCreationSnapshot(
        string serviceSid,
        TokenSigningAclObjectKind kind) =>
        new(
            kind,
            serviceSid,
            AreAccessRulesProtected: true,
            CreateRules(serviceSid, kind));

    public static IReadOnlyList<TokenSigningAclIssue> Validate(
        string serviceSid,
        TokenSigningAclSnapshot snapshot)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(serviceSid);
        ArgumentNullException.ThrowIfNull(snapshot);

        var allowedSids = new HashSet<string>(
            [serviceSid, LocalSystemSid, AdministratorsSid],
            StringComparer.OrdinalIgnoreCase);
        var issues = new List<TokenSigningAclIssue>();
        if (!snapshot.AreAccessRulesProtected)
        {
            issues.Add(new(
                TokenSigningAclIssueCode.AclNotProtected,
                null,
                "the DACL still inherits permissions; disable inheritance before adding explicit entries"));
        }

        if (string.IsNullOrWhiteSpace(snapshot.OwnerSid)
            || !allowedSids.Contains(snapshot.OwnerSid))
        {
            issues.Add(new(
                TokenSigningAclIssueCode.UnexpectedOwner,
                snapshot.OwnerSid,
                "the owner must be the service identity, LocalSystem, or built-in Administrators"));
        }

        var allowedRights = new Dictionary<string, TokenSigningAclRights>(StringComparer.OrdinalIgnoreCase);
        var expectedInheritance = snapshot.Kind == TokenSigningAclObjectKind.Directory
            ? TokenSigningAclInheritance.ContainerInherit | TokenSigningAclInheritance.ObjectInherit
            : TokenSigningAclInheritance.None;

        foreach (var rule in snapshot.Rules)
        {
            if (rule.IsInherited)
            {
                issues.Add(new(
                    TokenSigningAclIssueCode.InheritedRule,
                    rule.Sid,
                    "inherited access rules are not allowed on signing key material"));
                continue;
            }

            if (!rule.IsAllow)
            {
                issues.Add(new(
                    TokenSigningAclIssueCode.ExplicitDenyRule,
                    rule.Sid,
                    "explicit deny rules are not part of the minimal signing-key ACL"));
                continue;
            }

            if (!allowedSids.Contains(rule.Sid))
            {
                issues.Add(new(
                    TokenSigningAclIssueCode.UnexpectedAllowIdentity,
                    rule.Sid,
                    $"unrelated identity is granted {rule.Rights}"));
                continue;
            }

            if (rule.InheritanceFlags != expectedInheritance
                || rule.PropagationFlags != TokenSigningAclPropagation.None)
            {
                issues.Add(new(
                    TokenSigningAclIssueCode.UnexpectedInheritance,
                    rule.Sid,
                    $"expected inheritance flags '{expectedInheritance}' and no propagation flags"));
            }

            if (rule.AppliesToSelf)
            {
                allowedRights[rule.Sid] = allowedRights.TryGetValue(rule.Sid, out var current)
                    ? current | rule.Rights
                    : rule.Rights;
            }
        }

        if (!HasRights(allowedRights, serviceSid, TokenSigningAclRights.Read))
        {
            issues.Add(new(
                TokenSigningAclIssueCode.ServiceLacksReadAccess,
                serviceSid,
                "the service identity does not have read access"));
        }

        if (!HasRights(allowedRights, AdministratorsSid, TokenSigningAclRights.FullControl))
        {
            issues.Add(new(
                TokenSigningAclIssueCode.AdministratorsLackFullControl,
                AdministratorsSid,
                "built-in Administrators does not have FullControl"));
        }

        if (!HasRights(allowedRights, LocalSystemSid, TokenSigningAclRights.FullControl))
        {
            issues.Add(new(
                TokenSigningAclIssueCode.LocalSystemLacksFullControl,
                LocalSystemSid,
                "LocalSystem does not have FullControl"));
        }

        return issues;
    }

    public static string FormatDiagnosticMessage(
        string path,
        TokenSigningAclObjectKind kind,
        string serviceSid,
        IReadOnlyList<TokenSigningAclIssue> issues)
    {
        var objectDescription = kind == TokenSigningAclObjectKind.Directory
            ? "JWT signing key deployment directory"
            : "JWT signing key file";
        var inheritance = kind == TokenSigningAclObjectKind.Directory ? "(OI)(CI)" : string.Empty;
        var builder = new StringBuilder();
        builder.Append("Windows ACL validation failed for ")
            .Append(objectDescription)
            .Append(" '")
            .Append(path)
            .AppendLine("'.");
        builder.Append("Service, LocalSystem (").Append(LocalSystemSid).Append("), and built-in Administrators (")
            .Append(AdministratorsSid).AppendLine(") are the only allowed identities.");
        builder.Append("Existing ACLs are never modified automatically. Issues:");
        foreach (var issue in issues)
            builder.AppendLine().Append(" - ").Append(issue.Detail).Append(
                string.IsNullOrWhiteSpace(issue.Sid) ? string.Empty : $" (SID: {issue.Sid})");
        builder.AppendLine()
            .Append("Run from an elevated shell, remove any unexpected explicit entries, and restrict the DACL: ")
            .Append("icacls \"")
            .Append(path)
            .Append("\" /inheritance:r /grant:r \"*")
            .Append(serviceSid)
            .Append(':')
            .Append(inheritance)
            .Append("M\" \"*")
            .Append(LocalSystemSid)
            .Append(':')
            .Append(inheritance)
            .Append("F\" \"*")
            .Append(AdministratorsSid)
            .Append(':')
            .Append(inheritance)
            .Append("F\"");
        return builder.ToString();
    }

    private static bool HasRights(
        IReadOnlyDictionary<string, TokenSigningAclRights> rightsBySid,
        string sid,
        TokenSigningAclRights required)
    {
        return rightsBySid.TryGetValue(sid, out var rights)
            && (rights & required) == required;
    }
}

[SupportedOSPlatform("windows")]
internal static class WindowsTokenSigningKeyAcl
{
    public static void PrepareNewSecretDirectory(string directory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);

        var info = new DirectoryInfo(Path.GetFullPath(directory));
        var serviceSid = GetCurrentServiceSid();
        if (info.Exists)
        {
            EnsureDirectoryCompliant(info.FullName, serviceSid);
            return;
        }

        if (info.Parent is { } parent)
            Directory.CreateDirectory(parent.FullName);

        FileSystemAclExtensions.Create(info, CreateDirectorySecurity(serviceSid));
        EnsureDirectoryCompliant(info.FullName, serviceSid);
    }

    public static void ApplyCreatedFileAcl(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);

        var serviceSid = GetCurrentServiceSid();
        ApplyCreationAcl(path, TokenSigningAclObjectKind.File, serviceSid);
    }

    public static void ValidateExistingSecretFile(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);

        var fullPath = Path.GetFullPath(path);
        var directory = Path.GetDirectoryName(fullPath)
            ?? throw new InvalidOperationException("JWT signing key directory is invalid.");
        var serviceSid = GetCurrentServiceSid();
        var issues = new List<TokenSigningAclIssue>();
        var directoryIssues = ValidatePath(directory, TokenSigningAclObjectKind.Directory, serviceSid);
        var fileIssues = ValidatePath(fullPath, TokenSigningAclObjectKind.File, serviceSid);
        if (directoryIssues.Count == 0 && fileIssues.Count == 0)
            return;

        var message = new StringBuilder();
        if (directoryIssues.Count > 0)
        {
            message.Append(TokenSigningAclPolicy.FormatDiagnosticMessage(
                directory,
                TokenSigningAclObjectKind.Directory,
                serviceSid,
                directoryIssues));
        }

        if (fileIssues.Count > 0)
        {
            if (message.Length > 0)
                message.AppendLine().AppendLine();
            message.Append(TokenSigningAclPolicy.FormatDiagnosticMessage(
                fullPath,
                TokenSigningAclObjectKind.File,
                serviceSid,
                fileIssues));
        }

        throw new InvalidOperationException(message.ToString());
    }

    private static IReadOnlyList<TokenSigningAclIssue> ValidatePath(
        string path,
        TokenSigningAclObjectKind kind,
        string serviceSid)
    {
        try
        {
            FileSystemSecurity security;
            if (kind == TokenSigningAclObjectKind.Directory)
            {
                security = FileSystemAclExtensions.GetAccessControl(
                    new DirectoryInfo(path),
                    AccessControlSections.Access | AccessControlSections.Owner);
            }
            else
            {
                security = FileSystemAclExtensions.GetAccessControl(
                    new FileInfo(path),
                    AccessControlSections.Access | AccessControlSections.Owner);
            }

            return TokenSigningAclPolicy.Validate(
                serviceSid,
                CreateSnapshot(security, kind));
        }
        catch (Exception exception) when (exception is UnauthorizedAccessException or IOException)
        {
            return
            [
                new(
                    TokenSigningAclIssueCode.AclInspectionFailed,
                    null,
                    $"unable to inspect the ACL ({exception.GetType().Name}); grant the service ReadPermissions or run the check as an administrator"),
            ];
        }
    }

    private static void EnsureDirectoryCompliant(string directory, string serviceSid)
    {
        var issues = ValidatePath(directory, TokenSigningAclObjectKind.Directory, serviceSid);
        if (issues.Count == 0)
            return;

        throw new InvalidOperationException(TokenSigningAclPolicy.FormatDiagnosticMessage(
            directory,
            TokenSigningAclObjectKind.Directory,
            serviceSid,
            issues));
    }

    private static void ApplyCreationAcl(
        string path,
        TokenSigningAclObjectKind kind,
        string serviceSid)
    {
        FileSystemSecurity security;
        if (kind == TokenSigningAclObjectKind.Directory)
        {
            var info = new DirectoryInfo(path);
            security = FileSystemAclExtensions.GetAccessControl(info, AccessControlSections.Access);
            ApplyPolicy(security, kind, serviceSid);
            FileSystemAclExtensions.SetAccessControl(info, (DirectorySecurity)security);
            return;
        }

        var fileInfo = new FileInfo(path);
        security = FileSystemAclExtensions.GetAccessControl(fileInfo, AccessControlSections.Access);
        ApplyPolicy(security, kind, serviceSid);
        FileSystemAclExtensions.SetAccessControl(fileInfo, (FileSecurity)security);
    }

    private static void ApplyPolicy(
        FileSystemSecurity security,
        TokenSigningAclObjectKind kind,
        string serviceSid)
    {
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var existing in security
                     .GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier))
                     .Cast<FileSystemAccessRule>()
                     .ToArray())
        {
            security.RemoveAccessRuleSpecific(existing);
        }

        AddCreationRules(security, kind, serviceSid);
    }

    private static DirectorySecurity CreateDirectorySecurity(string serviceSid)
    {
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        AddCreationRules(security, TokenSigningAclObjectKind.Directory, serviceSid);
        return security;
    }

    private static void AddCreationRules(
        FileSystemSecurity security,
        TokenSigningAclObjectKind kind,
        string serviceSid)
    {
        foreach (var rule in TokenSigningAclPolicy.CreateRules(serviceSid, kind))
        {
            security.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(rule.Sid),
                (FileSystemRights)rule.Rights,
                (InheritanceFlags)rule.InheritanceFlags,
                (PropagationFlags)rule.PropagationFlags,
                AccessControlType.Allow));
        }
    }

    private static TokenSigningAclSnapshot CreateSnapshot(
        FileSystemSecurity security,
        TokenSigningAclObjectKind kind)
    {
        var ownerSid = (security.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier)?.Value;
        var rules = security
            .GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>()
            .Select(rule => new TokenSigningAclRule(
                ((SecurityIdentifier)rule.IdentityReference).Value,
                rule.IsInherited,
                rule.AccessControlType == AccessControlType.Allow,
                (TokenSigningAclRights)rule.FileSystemRights,
                (TokenSigningAclInheritance)rule.InheritanceFlags,
                (TokenSigningAclPropagation)rule.PropagationFlags))
            .ToArray();
        return new TokenSigningAclSnapshot(
            kind,
            ownerSid,
            security.AreAccessRulesProtected,
            rules);
    }

    private static string GetCurrentServiceSid()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return identity.User?.Value
            ?? throw new InvalidOperationException("The current Windows service identity has no user SID.");
    }
}
