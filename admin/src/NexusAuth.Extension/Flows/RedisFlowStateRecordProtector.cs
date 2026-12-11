using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.WebUtilities;

namespace NexusAuth.Extension;

internal sealed class RedisFlowStateRecordProtector
{
    internal const string Purpose = "NexusAuth.Extension.RedisFlowState.v2";
    internal const int MaxRecordBytes = 8 * 1024;

    private const string VersionPrefix = "v2|";

    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    };

    private readonly IDataProtector protector;

    internal RedisFlowStateRecordProtector(IDataProtectionProvider provider)
    {
        ArgumentNullException.ThrowIfNull(provider);
        protector = provider.CreateProtector(Purpose);
    }

    internal string Protect(FlowState flowState)
    {
        ArgumentNullException.ThrowIfNull(flowState);
        ArgumentException.ThrowIfNullOrEmpty(flowState.BrowserBinding);

        var bindingHash = HashBinding(flowState.BrowserBinding);
        if (flowState.CodeVerifier is null && flowState.Nonce is null)
            return EnsureWithinLimit($"{VersionPrefix}{bindingHash}|");

        var details = JsonSerializer.SerializeToUtf8Bytes(
            new FlowStateDetails(flowState.CodeVerifier, flowState.Nonce),
            SerializerOptions);
        var protectedPayload = WebEncoders.Base64UrlEncode(protector.Protect(details));
        return EnsureWithinLimit(
            $"{VersionPrefix}{bindingHash}|{protectedPayload}",
            nameof(flowState));
    }

    internal FlowState UnprotectOrBindingOnly(string record, string browserBinding)
    {
        ArgumentException.ThrowIfNullOrEmpty(browserBinding);

        var bindingOnly = new FlowState(browserBinding);
        if (string.IsNullOrEmpty(record)
            || Encoding.UTF8.GetByteCount(record) > MaxRecordBytes
            || !TryGetBindingHash(record, out var bindingHash)
            || !string.Equals(bindingHash, HashBinding(browserBinding), StringComparison.Ordinal)
            || !record.StartsWith(VersionPrefix, StringComparison.Ordinal))
        {
            return bindingOnly;
        }

        var payloadSeparator = record.IndexOf('|', VersionPrefix.Length);
        if (payloadSeparator < 0 || payloadSeparator == record.Length - 1)
            return bindingOnly;

        try
        {
            var protectedPayload = WebEncoders.Base64UrlDecode(
                record[(payloadSeparator + 1)..]);
            var detailsJson = protector.Unprotect(protectedPayload);
            var details = JsonSerializer.Deserialize<FlowStateDetails>(
                detailsJson,
                SerializerOptions);
            return details is null
                ? bindingOnly
                : new FlowState(browserBinding, details.CodeVerifier, details.Nonce);
        }
        catch (Exception exception)
            when (exception is not OutOfMemoryException)
        {
            return bindingOnly;
        }
    }

    internal static bool TryGetBindingHash(
        string record,
        out string bindingHash)
    {
        if (record.StartsWith(VersionPrefix, StringComparison.Ordinal))
        {
            var separator = record.IndexOf('|', VersionPrefix.Length);
            if (separator > VersionPrefix.Length)
            {
                bindingHash = record[VersionPrefix.Length..separator];
                return true;
            }
        }

        bindingHash = record;
        return record.Length > 0;
    }

    internal static string HashBinding(string browserBinding) =>
        Convert.ToHexString(
            SHA256.HashData(Encoding.UTF8.GetBytes(browserBinding)));

    private static string EnsureWithinLimit(
        string record,
        string? parameterName = null)
    {
        if (Encoding.UTF8.GetByteCount(record) <= MaxRecordBytes)
            return record;

        throw new ArgumentException(
            "Flow-state record is too large.",
            parameterName ?? nameof(record));
    }

    private sealed record FlowStateDetails(string? CodeVerifier, string? Nonce);
}
