using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;

namespace NexusAuth.Host.Authentication;

/// <summary>注册成功后传递到 Passkey 建档页的短期受保护状态。</summary>
public sealed record WebAuthnEnrollmentState(
    Guid UserId,
    DateTimeOffset? TokenInvalidBefore,
    DateTimeOffset ExpiresAt,
    string? ReturnUrl,
    string? TotpFactorState = null)
{
    public bool IsValidFor(
        Guid userId,
        DateTimeOffset? currentTokenInvalidBefore,
        DateTimeOffset now)
    {
        if (UserId == Guid.Empty || UserId != userId || now >= ExpiresAt)
            return false;

        if (TokenInvalidBefore.HasValue != currentTokenInvalidBefore.HasValue)
            return false;

        return !TokenInvalidBefore.HasValue
            || TokenInvalidBefore.Value.UtcTicks == currentTokenInvalidBefore!.Value.UtcTicks;
    }
}

/// <summary>使用 ASP.NET Core Data Protection 签名并限时保护建档状态。</summary>
public class WebAuthnEnrollmentStateProtector : IWebAuthnEnrollmentStateProtector
{
    private const string Purpose = "WebAuthnNexusAuth.PasskeyEnrollment.v3";
    private readonly ITimeLimitedDataProtector _protector;

    public WebAuthnEnrollmentStateProtector(IDataProtectionProvider provider)
    {
        _protector = provider.CreateProtector(Purpose).ToTimeLimitedDataProtector();
    }

    public string Protect(WebAuthnEnrollmentState state, TimeSpan lifetime) =>
        _protector.Protect(JsonSerializer.Serialize(state), lifetime);

    /// <summary>验证令牌签名与有效期，并还原可信的用户和返回地址。</summary>
    public bool TryUnprotect(string? token, out WebAuthnEnrollmentState? state)
    {
        state = null;
        if (string.IsNullOrWhiteSpace(token))
            return false;

        try
        {
            var payload = _protector.Unprotect(token);
            using var document = JsonDocument.Parse(payload);
            var root = document.RootElement;
            if (!root.TryGetProperty(nameof(WebAuthnEnrollmentState.UserId), out _)
                || !root.TryGetProperty(nameof(WebAuthnEnrollmentState.TokenInvalidBefore), out _)
                || !root.TryGetProperty(nameof(WebAuthnEnrollmentState.ExpiresAt), out _)
                || !root.TryGetProperty(nameof(WebAuthnEnrollmentState.ReturnUrl), out _)
                || !root.TryGetProperty(nameof(WebAuthnEnrollmentState.TotpFactorState), out _))
                return false;

            state = root.Deserialize<WebAuthnEnrollmentState>();
            return state is not null
                && state.UserId != Guid.Empty
                && state.ExpiresAt != default
                && !string.IsNullOrWhiteSpace(state.TotpFactorState);
        }
        catch (CryptographicException)
        {
            return false;
        }
        catch (JsonException)
        {
            return false;
        }
    }
}
