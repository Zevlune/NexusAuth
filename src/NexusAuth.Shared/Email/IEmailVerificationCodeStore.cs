using Luck.Framework.Infrastructure.DependencyInjectionModule;

namespace NexusAuth.Shared.Email;

public interface IEmailVerificationCodeStore : IScopedDependency
{
    Task<EmailVerificationSendReservation> TryReserveSendAsync(
        string normalizedEmail,
        string purpose,
        string challengeKey,
        string code,
        byte[] salt,
        DateTimeOffset now,
        TimeSpan lifetime,
        TimeSpan cooldown,
        int maxAttempts,
        CancellationToken cancellationToken = default);

    Task RemoveChallengeAsync(
        string challengeKey,
        byte[] salt,
        CancellationToken cancellationToken = default);

    Task<bool> TryMatchAsync(
        string challengeKey,
        string code,
        DateTimeOffset now,
        int maxAttempts,
        bool consume,
        CancellationToken cancellationToken = default);
}

public enum EmailVerificationSendStatus
{
    Reserved,
    Cooldown,
    ExistingCode,
    LimitReached
}

public sealed record EmailVerificationSendReservation(
    EmailVerificationSendStatus Status,
    int RetryAfterSeconds = 0);
