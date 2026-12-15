namespace NexusAuth.Application.Services.Tokens;

internal static class TokenSigningKeySourceUtilities
{
    public static string ResolvePath(string contentRootPath, string configuredPath, string settingName)
    {
        if (string.IsNullOrWhiteSpace(configuredPath))
            throw new InvalidOperationException($"{settingName} path is not configured.");

        return Path.IsPathRooted(configuredPath)
            ? configuredPath
            : Path.Combine(contentRootPath, configuredPath);
    }

    public static object CreateRsaJwk(string keyId, RSAParameters parameters)
    {
        return new Dictionary<string, object?>
        {
            ["kty"] = "RSA",
            ["use"] = "sig",
            ["kid"] = keyId,
            ["alg"] = "RS256",
            ["n"] = Base64UrlEncoder.Encode(parameters.Modulus),
            ["e"] = Base64UrlEncoder.Encode(parameters.Exponent),
        };
    }

    public static void RestrictFilePermissions(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            WindowsTokenSigningKeyAcl.ApplyCreatedFileAcl(path);
            return;
        }

        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
    }

    public static void EnsureExistingSecretPermissions(string path)
    {
        if (OperatingSystem.IsWindows())
            WindowsTokenSigningKeyAcl.ValidateExistingSecretFile(path);
    }

    public static void WriteNewSecretFile(string path, byte[] contents)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        ArgumentNullException.ThrowIfNull(contents);

        var fullPath = Path.GetFullPath(path);
        var directory = Path.GetDirectoryName(fullPath)
            ?? throw new InvalidOperationException("Signing key directory is invalid.");

        if (!OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(directory);
            File.WriteAllBytes(fullPath, contents);
            RestrictFilePermissions(fullPath);
            return;
        }

        // This path is only used when generating a missing development key.
        // Existing keys never reach this code and are validated without changes.
        WindowsTokenSigningKeyAcl.PrepareNewSecretDirectory(directory);
        var created = false;
        try
        {
            // Create the empty file only after the directory is restricted,
            // then protect the file before writing private key material.
            using (new FileStream(fullPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
            }
            created = true;
            WindowsTokenSigningKeyAcl.ApplyCreatedFileAcl(fullPath);
            using (var stream = new FileStream(fullPath, FileMode.Open, FileAccess.Write, FileShare.None))
                stream.Write(contents);
            WindowsTokenSigningKeyAcl.ValidateExistingSecretFile(fullPath);
        }
        catch
        {
            if (created)
            {
                try
                {
                    File.Delete(fullPath);
                }
                catch
                {
                    // Preserve the original ACL or write failure.
                }
            }

            throw;
        }
    }
}
