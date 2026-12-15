using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using NexusAuth.Application.Services.Tokens;
using Xunit;

namespace NexusAuth.Host.IntegrationTests;

public sealed class TokenSigningKeyAclTests
{
    private const string ServiceSid = "S-1-5-21-1000-1001";
    private const string BuiltinUsersSid = "S-1-5-32-545";

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Creation_policy_uses_only_service_system_and_administrators(bool isDirectory)
    {
        var kind = isDirectory
            ? TokenSigningAclObjectKind.Directory
            : TokenSigningAclObjectKind.File;
        var rules = TokenSigningAclPolicy.CreateRules(ServiceSid, kind);

        Assert.Equal(3, rules.Count);
        var service = Assert.Single(rules, rule => rule.Sid == ServiceSid);
        Assert.Equal(TokenSigningAclRights.Modify, service.Rights);
        var expectedInheritance = kind == TokenSigningAclObjectKind.Directory
            ? TokenSigningAclInheritance.ContainerInherit | TokenSigningAclInheritance.ObjectInherit
            : TokenSigningAclInheritance.None;
        Assert.All(rules, rule =>
        {
            Assert.False(rule.IsInherited);
            Assert.True(rule.IsAllow);
            Assert.Equal(expectedInheritance, rule.InheritanceFlags);
            Assert.Equal(TokenSigningAclPropagation.None, rule.PropagationFlags);
        });
        Assert.Equal(
            TokenSigningAclRights.FullControl,
            Assert.Single(rules, rule => rule.Sid == TokenSigningAclPolicy.LocalSystemSid).Rights);
        Assert.Equal(
            TokenSigningAclRights.FullControl,
            Assert.Single(rules, rule => rule.Sid == TokenSigningAclPolicy.AdministratorsSid).Rights);
        Assert.Empty(TokenSigningAclPolicy.Validate(
            ServiceSid,
            TokenSigningAclPolicy.CreateCreationSnapshot(ServiceSid, kind)));
    }

    [Fact]
    public void Validation_reports_inherited_untrusted_owner_and_deny_rules()
    {
        var snapshot = new TokenSigningAclSnapshot(
            TokenSigningAclObjectKind.Directory,
            BuiltinUsersSid,
            AreAccessRulesProtected: false,
            [
                new(
                    ServiceSid,
                    IsInherited: true,
                    IsAllow: true,
                    TokenSigningAclRights.Read,
                    TokenSigningAclInheritance.ContainerInherit | TokenSigningAclInheritance.ObjectInherit,
                    TokenSigningAclPropagation.None),
                new(
                    BuiltinUsersSid,
                    IsInherited: false,
                    IsAllow: true,
                    TokenSigningAclRights.Read,
                    TokenSigningAclInheritance.ContainerInherit | TokenSigningAclInheritance.ObjectInherit,
                    TokenSigningAclPropagation.None),
                new(
                    TokenSigningAclPolicy.AdministratorsSid,
                    IsInherited: false,
                    IsAllow: false,
                    TokenSigningAclRights.FullControl,
                    TokenSigningAclInheritance.ContainerInherit | TokenSigningAclInheritance.ObjectInherit,
                    TokenSigningAclPropagation.None),
            ]);

        var issues = TokenSigningAclPolicy.Validate(ServiceSid, snapshot);

        Assert.Contains(issues, issue => issue.Code == TokenSigningAclIssueCode.AclNotProtected);
        Assert.Contains(issues, issue => issue.Code == TokenSigningAclIssueCode.InheritedRule);
        Assert.Contains(issues, issue => issue.Code == TokenSigningAclIssueCode.ExplicitDenyRule);
        Assert.Contains(issues, issue => issue.Code == TokenSigningAclIssueCode.UnexpectedOwner);
        Assert.Contains(issues, issue => issue.Code == TokenSigningAclIssueCode.UnexpectedAllowIdentity);
        Assert.Contains(issues, issue => issue.Code == TokenSigningAclIssueCode.ServiceLacksReadAccess);
    }

    [Fact]
    public void Policy_masks_match_windows_file_system_acl_values()
    {
        Assert.Equal(0x00020089u, (uint)TokenSigningAclRights.Read);
        Assert.Equal(0x000301BFu, (uint)TokenSigningAclRights.Modify);
        Assert.Equal(0x001F01FFu, (uint)TokenSigningAclRights.FullControl);
        Assert.Equal(1, (int)TokenSigningAclInheritance.ContainerInherit);
        Assert.Equal(2, (int)TokenSigningAclInheritance.ObjectInherit);
        Assert.Equal(1, (int)TokenSigningAclPropagation.NoPropagateInherit);
        Assert.Equal(2, (int)TokenSigningAclPropagation.InheritOnly);
    }

    [Fact]
    public void Validation_requires_service_read_and_privileged_full_control()
    {
        var snapshot = new TokenSigningAclSnapshot(
            TokenSigningAclObjectKind.File,
            ServiceSid,
            AreAccessRulesProtected: true,
            [
                new(
                    ServiceSid,
                    IsInherited: false,
                    IsAllow: true,
                    TokenSigningAclRights.WriteDataOrCreateFile,
                    TokenSigningAclInheritance.None,
                    TokenSigningAclPropagation.None),
                new(
                    TokenSigningAclPolicy.AdministratorsSid,
                    IsInherited: false,
                    IsAllow: true,
                    TokenSigningAclRights.Modify,
                    TokenSigningAclInheritance.None,
                    TokenSigningAclPropagation.None),
            ]);

        var issues = TokenSigningAclPolicy.Validate(ServiceSid, snapshot);

        Assert.Contains(issues, issue => issue.Code == TokenSigningAclIssueCode.ServiceLacksReadAccess);
        Assert.Contains(issues, issue => issue.Code == TokenSigningAclIssueCode.AdministratorsLackFullControl);
        Assert.Contains(issues, issue => issue.Code == TokenSigningAclIssueCode.LocalSystemLacksFullControl);
    }

    [Fact]
    public void Diagnostic_never_claims_to_modify_existing_acls()
    {
        var message = TokenSigningAclPolicy.FormatDiagnosticMessage(
            @"C:\ProgramData\NexusAuth\signing-key.json",
            TokenSigningAclObjectKind.File,
            ServiceSid,
            [
                new(
                    TokenSigningAclIssueCode.UnexpectedAllowIdentity,
                    BuiltinUsersSid,
                    "unrelated identity is granted Read"),
            ]);

        Assert.Contains("Existing ACLs are never modified automatically.", message);
        Assert.Contains(ServiceSid, message);
        Assert.Contains($"*{TokenSigningAclPolicy.LocalSystemSid}:F", message);
        Assert.Contains($"*{TokenSigningAclPolicy.AdministratorsSid}:F", message);
        Assert.Contains("icacls", message);
    }

    [UnixFact]
    [UnsupportedOSPlatform("windows")]
    public void Unix_flow_writes_owner_only_files_and_keeps_existing_modes()
    {
        var root = Path.Combine(Path.GetTempPath(), $"nexusauth-signing-unix-{Guid.NewGuid():N}");
        try
        {
            var newPath = Path.Combine(root, "new-signing-key.json");
            byte[] contents = [1, 2, 3, 4];
            TokenSigningKeySourceUtilities.WriteNewSecretFile(newPath, contents);

            Assert.Equal(contents, File.ReadAllBytes(newPath));
            Assert.Equal(
                UnixFileMode.UserRead | UnixFileMode.UserWrite,
                File.GetUnixFileMode(newPath));

            var existingPath = Path.Combine(root, "existing-signing-key.json");
            using var rsa = RSA.Create(2048);
            TokenSigningKeySourceUtilities.WriteNewSecretFile(
                existingPath,
                JsonSerializer.SerializeToUtf8Bytes(new
                {
                    KeyId = "unix-existing-test",
                    PrivateKeyPkcs8 = Convert.ToBase64String(rsa.ExportRSAPrivateKey()),
                }));
            var existingMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead;
            File.SetUnixFileMode(existingPath, existingMode);

            var source = new RsaKeyFileTokenSigningKeySource();
            using var material = source.Load(new TokenSigningKeySourceContext(
                new TokenSigningKeyOptions
                {
                    Source = source.Name,
                    IsActive = true,
                    Path = existingPath,
                },
                root,
                IsDevelopment: false));

            Assert.Equal("unix-existing-test", material.KeyId);
            Assert.Equal(existingMode, File.GetUnixFileMode(existingPath));
        }
        finally
        {
            if (Directory.Exists(root))
                Directory.Delete(root, recursive: true);
        }
    }

    [WindowsFact]
    [SupportedOSPlatform("windows")]
    public void Windows_created_secret_is_readable_by_the_service_and_has_no_low_privilege_ace()
    {
        var root = Path.Combine(Path.GetTempPath(), $"nexusauth-signing-windows-{Guid.NewGuid():N}");
        try
        {
            var directory = Path.Combine(root, "nested");
            var path = Path.Combine(directory, "signing-key.json");
            byte[] contents = [5, 4, 3, 2, 1];
            TokenSigningKeySourceUtilities.WriteNewSecretFile(path, contents);

            Assert.Equal(contents, File.ReadAllBytes(path));
            var serviceSid = WindowsIdentity.GetCurrent().User?.Value
                ?? throw new InvalidOperationException("The test process has no Windows user SID.");
            AssertMinimalAcl(directory, isDirectory: true, serviceSid);
            AssertMinimalAcl(path, isDirectory: false, serviceSid);
            Assert.Null(Record.Exception(() => WindowsTokenSigningKeyAcl.ValidateExistingSecretFile(path)));
        }
        finally
        {
            if (Directory.Exists(root))
                Directory.Delete(root, recursive: true);
        }
    }

    [WindowsFact]
    [SupportedOSPlatform("windows")]
    public void Windows_existing_acl_is_diagnosed_without_being_rewritten()
    {
        var root = Path.Combine(Path.GetTempPath(), $"nexusauth-signing-existing-{Guid.NewGuid():N}");
        try
        {
            Directory.CreateDirectory(root);
            var path = Path.Combine(root, "signing-key.json");
            File.WriteAllText(path, "{}");

            var usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
            var fileInfo = new FileInfo(path);
            var security = FileSystemAclExtensions.GetAccessControl(
                fileInfo,
                AccessControlSections.Access | AccessControlSections.Owner);
            security.SetAccessRuleProtection(isProtected: false, preserveInheritance: true);
            security.AddAccessRule(new FileSystemAccessRule(
                usersSid,
                FileSystemRights.Read,
                AccessControlType.Allow));
            FileSystemAclExtensions.SetAccessControl(fileInfo, security);
            var directoryBefore = ReadSddl(root, isDirectory: true);
            var fileBefore = ReadSddl(path, isDirectory: false);

            var source = new RsaKeyFileTokenSigningKeySource();
            var exception = Assert.Throws<InvalidOperationException>(() => source.Load(
                new TokenSigningKeySourceContext(
                    new TokenSigningKeyOptions
                    {
                        Source = source.Name,
                        IsActive = true,
                        Path = path,
                    },
                    root,
                    IsDevelopment: false)));

            Assert.Contains("Existing ACLs are never modified automatically.", exception.Message);
            Assert.Contains("icacls", exception.Message);
            Assert.Equal(directoryBefore, ReadSddl(root, isDirectory: true));
            Assert.Equal(fileBefore, ReadSddl(path, isDirectory: false));
        }
        finally
        {
            if (Directory.Exists(root))
                Directory.Delete(root, recursive: true);
        }
    }

    [WindowsFact]
    [SupportedOSPlatform("windows")]
    public void Windows_new_secret_does_not_rewrite_an_existing_unrestricted_directory()
    {
        var root = Path.Combine(Path.GetTempPath(), $"nexusauth-signing-directory-{Guid.NewGuid():N}");
        try
        {
            Directory.CreateDirectory(root);
            var usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
            var directoryInfo = new DirectoryInfo(root);
            var security = FileSystemAclExtensions.GetAccessControl(
                directoryInfo,
                AccessControlSections.Access | AccessControlSections.Owner);
            security.SetAccessRuleProtection(isProtected: false, preserveInheritance: true);
            security.AddAccessRule(new FileSystemAccessRule(
                usersSid,
                FileSystemRights.Read,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            FileSystemAclExtensions.SetAccessControl(directoryInfo, security);
            var directoryBefore = ReadSddl(root, isDirectory: true);
            var path = Path.Combine(root, "signing-key.json");

            var exception = Assert.Throws<InvalidOperationException>(() =>
                TokenSigningKeySourceUtilities.WriteNewSecretFile(path, [1, 2, 3]));

            Assert.Contains("Existing ACLs are never modified automatically.", exception.Message);
            Assert.False(File.Exists(path));
            Assert.Equal(directoryBefore, ReadSddl(root, isDirectory: true));
        }
        finally
        {
            if (Directory.Exists(root))
                Directory.Delete(root, recursive: true);
        }
    }

    [SupportedOSPlatform("windows")]
    private static void AssertMinimalAcl(string path, bool isDirectory, string serviceSid)
    {
        FileSystemSecurity security;
        if (isDirectory)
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

        Assert.True(security.AreAccessRulesProtected);

        var allowedSids = new HashSet<string>(
            [serviceSid, TokenSigningAclPolicy.LocalSystemSid, TokenSigningAclPolicy.AdministratorsSid],
            StringComparer.OrdinalIgnoreCase);
        var rules = security
            .GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>()
            .ToArray();
        Assert.NotEmpty(rules);
        Assert.All(rules, rule =>
        {
            Assert.False(rule.IsInherited);
            Assert.Equal(AccessControlType.Allow, rule.AccessControlType);
            Assert.Contains(((SecurityIdentifier)rule.IdentityReference).Value, allowedSids);
        });

        var lowPrivilegeSids = new HashSet<string>(
            [
                new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null).Value,
                new SecurityIdentifier(WellKnownSidType.WorldSid, null).Value,
                new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null).Value,
            ],
            StringComparer.OrdinalIgnoreCase);
        Assert.DoesNotContain(
            rules,
            rule => lowPrivilegeSids.Contains(((SecurityIdentifier)rule.IdentityReference).Value));
    }

    [SupportedOSPlatform("windows")]
    private static string ReadSddl(string path, bool isDirectory)
    {
        FileSystemSecurity security;
        if (isDirectory)
        {
            security = FileSystemAclExtensions.GetAccessControl(
                new DirectoryInfo(path),
                AccessControlSections.Access);
        }
        else
        {
            security = FileSystemAclExtensions.GetAccessControl(
                new FileInfo(path),
                AccessControlSections.Access);
        }

        return security.GetSecurityDescriptorSddlForm(AccessControlSections.Access);
    }

    private sealed class WindowsFactAttribute : FactAttribute
    {
        public WindowsFactAttribute()
        {
            if (!OperatingSystem.IsWindows())
                Skip = "Requires Windows ACL APIs.";
        }
    }

    private sealed class UnixFactAttribute : FactAttribute
    {
        public UnixFactAttribute()
        {
            if (OperatingSystem.IsWindows())
                Skip = "Verifies Unix file-mode behavior.";
        }
    }
}
