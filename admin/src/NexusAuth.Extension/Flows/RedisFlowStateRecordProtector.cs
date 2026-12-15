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
    private const string SourceVersionPrefix = "v3|";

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
        if (flowState.CodeVerifier is null
            && flowState.Nonce is null
            && string.IsNullOrEmpty(flowState.SourceKey))
            return EnsureWithinLimit($"{VersionPrefix}{bindingHash}|");

        var details = JsonSerializer.SerializeToUtf8Bytes(
            new FlowStateDetails(
                flowState.CodeVerifier,
                flowState.Nonce,
                flowState.SourceKey),
            SerializerOptions);
        var protectedPayload = WebEncoders.Base64UrlEncode(protector.Protect(details));
        if (!string.IsNullOrEmpty(flowState.SourceKey))
        {
            return EnsureWithinLimit(
                $"{SourceVersionPrefix}{bindingHash}|{HashBinding(flowState.SourceKey)}|{protectedPayload}",
                nameof(flowState));
        }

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
            || !TryGetPayloadStart(record, out var payloadStart))
        {
            return bindingOnly;
        }

        if (payloadStart >= record.Length)
            return bindingOnly;

        try
        {
            var protectedPayload = WebEncoders.Base64UrlDecode(
                record[payloadStart..]);
            var detailsJson = protector.Unprotect(protectedPayload);
            var details = JsonSerializer.Deserialize<FlowStateDetails>(
                detailsJson,
                SerializerOptions);
            return details is null
                ? bindingOnly
                : new FlowState(
                    browserBinding,
                    details.CodeVerifier,
                    details.Nonce,
                    details.SourceKey);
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
        if (record.StartsWith(SourceVersionPrefix, StringComparison.Ordinal))
        {
            var separator = record.IndexOf('|', SourceVersionPrefix.Length);
            if (separator > SourceVersionPrefix.Length)
            {
                bindingHash = record[SourceVersionPrefix.Length..separator];
                return true;
            }
        }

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

    internal static bool TryGetSourceHash(
        string record,
        out string sourceHash)
    {
        if (record.StartsWith(SourceVersionPrefix, StringComparison.Ordinal))
        {
            var bindingSeparator = record.IndexOf('|', SourceVersionPrefix.Length);
            var sourceSeparator = bindingSeparator < 0
                ? -1
                : record.IndexOf('|', bindingSeparator + 1);
            if (bindingSeparator > SourceVersionPrefix.Length
                && sourceSeparator > bindingSeparator + 1)
            {
                sourceHash = record[(bindingSeparator + 1)..sourceSeparator];
                return true;
            }
        }

        sourceHash = string.Empty;
        return false;
    }

    internal static string HashBinding(string browserBinding) =>
        Convert.ToHexString(
            SHA256.HashData(Encoding.UTF8.GetBytes(browserBinding)));

    private static bool TryGetPayloadStart(string record, out int payloadStart)
    {
        if (record.StartsWith(VersionPrefix, StringComparison.Ordinal))
        {
            var separator = record.IndexOf('|', VersionPrefix.Length);
            payloadStart = separator < 0 ? -1 : separator + 1;
            return payloadStart > 0;
        }

        if (!record.StartsWith(SourceVersionPrefix, StringComparison.Ordinal))
        {
            payloadStart = -1;
            return false;
        }

        var bindingSeparator = record.IndexOf('|', SourceVersionPrefix.Length);
        if (bindingSeparator < 0)
        {
            payloadStart = -1;
            return false;
        }

        var sourceSeparator = record.IndexOf('|', bindingSeparator + 1);
        payloadStart = sourceSeparator < 0 ? -1 : sourceSeparator + 1;
        return payloadStart > 0;
    }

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

    private sealed record FlowStateDetails(
        string? CodeVerifier,
        string? Nonce,
        string? SourceKey);
}
