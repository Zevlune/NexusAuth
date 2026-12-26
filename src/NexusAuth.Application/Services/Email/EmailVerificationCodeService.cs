using NexusAuth.Shared.Email;
using System.Net.Mail;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace NexusAuth.Application.Services.Email;

public sealed class EmailVerificationCodeService(
    IServiceScopeFactory scopeFactory,
    IOptions<SmtpOptions> smtpOptions,
    TimeProvider timeProvider,
    IOptionsMonitor<SmtpOptions>? liveOptions = null) : IEmailVerificationCodeService
{
    private static readonly HashSet<string> AllowedPurposes = new(StringComparer.Ordinal)
    {
        "verify-email",
        "reset-password",
        "login"
    };

    private SmtpOptions Settings => liveOptions?.CurrentValue ?? smtpOptions.Value;
    public int CooldownSeconds => Settings.VerificationCodeCooldownSeconds;
    public int LifetimeMinutes => Settings.VerificationCodeLifetimeMinutes;
    private static readonly TimeSpan SendWindow = TimeSpan.FromHours(1);
    private const int MaxSendsPerWindow = 10;
    private const int MaxAttempts = 5;

    public bool IsAvailable => Settings.Enabled;

    public async Task SendAsync(string email, string purpose, string binding, CancellationToken cancellationToken = default)
    {
        EnsurePurpose(purpose);
        ArgumentException.ThrowIfNullOrWhiteSpace(binding);
        if (!IsAvailable)
            throw new InvalidOperationException("Email verification is not available because SMTP is disabled.");
        var settings = Settings;
        var lifetime = TimeSpan.FromMinutes(settings.VerificationCodeLifetimeMinutes);
        var cooldown = TimeSpan.FromSeconds(settings.VerificationCodeCooldownSeconds);

        var normalizedEmail = NormalizeEmail(email);
        var now = timeProvider.GetUtcNow();
        var code = RandomNumberGenerator.GetInt32(0, 1_000_000).ToString("D6", System.Globalization.CultureInfo.InvariantCulture);
        var salt = RandomNumberGenerator.GetBytes(16);
        var challengeKey = ChallengeKey(normalizedEmail, purpose, binding);

        await using var scope = scopeFactory.CreateAsyncScope();
        var store = scope.ServiceProvider.GetRequiredService<IEmailVerificationCodeStore>();
        var limiter = scope.ServiceProvider.GetRequiredService<EmailSendRateLimiter>();
        var reservation = await limiter.ReserveAsync(normalizedEmail, now, cooldown, SendWindow, MaxSendsPerWindow,
            ct => store.TryReserveSendAsync(
                normalizedEmail, purpose, challengeKey, code, salt, now,
                lifetime, cooldown, MaxAttempts, ct),
            cancellationToken).ConfigureAwait(false);

        switch (reservation.Status)
        {
            case EmailVerificationSendStatus.Cooldown:
                throw new EmailCodeRequestException(
                    $"请在 {reservation.RetryAfterSeconds} 秒后再请求验证码。",
                    reservation.RetryAfterSeconds);
            case EmailVerificationSendStatus.ExistingCode:
                throw new EmailCodeRequestException(
                    "存在有效的验证码，请使用已收到的验证码。",
                    0,
                    true);
            case EmailVerificationSendStatus.LimitReached:
                throw new InvalidOperationException("The email verification send limit has been reached.");
            case EmailVerificationSendStatus.Reserved:
                break;
            default:
                throw new InvalidOperationException("Unsupported email verification send status.");
        }

        try
        {
            var sender = scope.ServiceProvider.GetRequiredService<IEmailSender>();
            var purposeLabel = purpose switch
            {
                "verify-email" => "邮箱绑定",
                "reset-password" => "密码找回",
                "login" => "登录",
                _ => throw new InvalidOperationException("Unsupported email verification purpose.")
            };
            await sender.SendAsync(
                normalizedEmail,
                "NexusAuth 邮箱验证码",
                $"您好，您正在进行 NexusAuth{purposeLabel}操作。验证码：{code}，{settings.VerificationCodeLifetimeMinutes} 分钟内有效。若非本人操作，请忽略此邮件。",
                cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            try
            {
                await store.RemoveChallengeAsync(challengeKey, salt, CancellationToken.None).ConfigureAwait(false);
            }
            catch
            {
                // Preserve the delivery or cancellation exception.
            }
            throw;
        }
    }

    public Task<bool> TryConsumeAsync(
        string email,
        string purpose,
        string binding,
        string code,
        CancellationToken cancellationToken = default) =>
        TryMatchAsync(email, purpose, binding, code, consume: true, cancellationToken);

    /// <summary>
    /// 中文注释：校验验证码但不消费，用于还需要继续校验其他因素（例如动态码）的流程；
    /// 错误尝试与 <see cref="TryConsumeAsync"/> 共用同一失败次数上限。
    /// </summary>
    public Task<bool> TryVerifyAsync(
        string email,
        string purpose,
        string binding,
        string code,
        CancellationToken cancellationToken = default) =>
        TryMatchAsync(email, purpose, binding, code, consume: false, cancellationToken);

    private async Task<bool> TryMatchAsync(
        string email,
        string purpose,
        string binding,
        string code,
        bool consume,
        CancellationToken cancellationToken)
    {
        if (!AllowedPurposes.Contains(purpose)
            || string.IsNullOrWhiteSpace(binding)
            || !TryNormalizeEmail(email, out var normalizedEmail)
            || string.IsNullOrEmpty(code))
            return false;

        await using var scope = scopeFactory.CreateAsyncScope();
        var store = scope.ServiceProvider.GetRequiredService<IEmailVerificationCodeStore>();
        return await store.TryMatchAsync(
            ChallengeKey(normalizedEmail, purpose, binding),
            code,
            timeProvider.GetUtcNow(),
            MaxAttempts,
            consume,
            cancellationToken).ConfigureAwait(false);
    }

    private static void EnsurePurpose(string purpose)
    {
        if (!AllowedPurposes.Contains(purpose))
            throw new ArgumentException("Unsupported email verification purpose.", nameof(purpose));
    }

    private static string NormalizeEmail(string? email)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(email);
        var normalized = email.Trim();
        if (normalized.Length > 256
            || !MailAddress.TryCreate(normalized, out var address)
            || !string.Equals(address.Address, normalized, StringComparison.OrdinalIgnoreCase)
            || normalized.Any(char.IsControl))
            throw new ArgumentException("A single valid email address is required.", nameof(email));
        return address.Address.ToLowerInvariant();
    }

    private static bool TryNormalizeEmail(string? email, out string normalized)
    {
        try
        {
            normalized = NormalizeEmail(email);
            return true;
        }
        catch (ArgumentException)
        {
            normalized = string.Empty;
            return false;
        }
    }

    private static string ChallengeKey(string email, string purpose, string binding)
    {
        var input = Encoding.UTF8.GetBytes($"{email}\0{purpose}\0{binding}");
        return Convert.ToHexString(SHA256.HashData(input));
    }
}
