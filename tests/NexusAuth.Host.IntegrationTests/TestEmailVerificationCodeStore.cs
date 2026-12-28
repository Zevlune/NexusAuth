using System.Security.Cryptography;
using System.Text;
using NexusAuth.Shared.Email;

namespace NexusAuth.Host.IntegrationTests;

internal sealed class TestEmailVerificationCodeStore : IEmailVerificationCodeStore
{
    private readonly object gate = new();
    private readonly Dictionary<string, Challenge> challenges = new(StringComparer.Ordinal);

    public Task<EmailVerificationSendReservation> TryReserveSendAsync(
        string normalizedEmail,
        string purpose,
        string challengeKey,
        string code,
        byte[] salt,
        DateTimeOffset now,
        TimeSpan lifetime,
        TimeSpan cooldown,
        int maxAttempts,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        lock (gate)
        {
            if (challenges.TryGetValue(challengeKey, out var existing)
                && existing.ExpiresAt > now
                && existing.FailedAttempts < maxAttempts)
            {
                return Task.FromResult(new EmailVerificationSendReservation(
                    EmailVerificationSendStatus.ExistingCode));
            }

            challenges[challengeKey] = Challenge.Create(code, salt, now + lifetime);

            return Task.FromResult(new EmailVerificationSendReservation(
                EmailVerificationSendStatus.Reserved));
        }
    }

    public Task RemoveChallengeAsync(
        string challengeKey,
        byte[] salt,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        lock (gate)
        {
            if (challenges.TryGetValue(challengeKey, out var challenge)
                && CryptographicOperations.FixedTimeEquals(challenge.Salt, salt))
                challenges.Remove(challengeKey);
        }

        return Task.CompletedTask;
    }

    public Task<bool> TryMatchAsync(
        string challengeKey,
        string code,
        DateTimeOffset now,
        int maxAttempts,
        bool consume,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        lock (gate)
        {
            if (!challenges.TryGetValue(challengeKey, out var challenge))
                return Task.FromResult(false);

            if (challenge.ExpiresAt <= now)
            {
                challenges.Remove(challengeKey);
                return Task.FromResult(false);
            }

            if (CryptographicOperations.FixedTimeEquals(challenge.Hash, Hash(code, challenge.Salt)))
            {
                if (consume)
                    challenges.Remove(challengeKey);
                return Task.FromResult(true);
            }

            challenge.FailedAttempts++;
            if (challenge.FailedAttempts >= maxAttempts)
                challenges.Remove(challengeKey);

            return Task.FromResult(false);
        }
    }

    private static byte[] Hash(string code, byte[] salt)
    {
        var codeBytes = Encoding.UTF8.GetBytes(code);
        var input = new byte[salt.Length + codeBytes.Length];
        salt.CopyTo(input, 0);
        codeBytes.CopyTo(input, salt.Length);
        return SHA256.HashData(input);
    }

    private sealed class Challenge
    {
        private Challenge(byte[] salt, byte[] hash, DateTimeOffset expiresAt)
        {
            Salt = salt;
            Hash = hash;
            ExpiresAt = expiresAt;
        }

        public byte[] Salt { get; }
        public byte[] Hash { get; }
        public DateTimeOffset ExpiresAt { get; }
        public int FailedAttempts { get; set; }

        public static Challenge Create(string code, byte[] salt, DateTimeOffset expiresAt)
        {
            var saltCopy = salt.ToArray();
            return new Challenge(saltCopy, Hash(code, saltCopy), expiresAt);
        }
    }
}
