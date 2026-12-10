using System.Security.Cryptography;
using System.Text;
using NexusAuth.Application.Services.Security;
using NexusAuth.Shared.Email;

namespace NexusAuth.Application.Services.Email;

// Process-local protection. A gateway or shared limiter is needed for a
// deployment-wide limit when multiple hosts accept requests.
public sealed class EmailSendRateLimiter : IDisposable
{
    public const int DefaultCapacity = 100_000;

    private readonly BoundedSecurityStateCache<SendState> cache;
    private readonly SemaphoreSlim[] locks = Enumerable.Range(0, 256).Select(_ => new SemaphoreSlim(1, 1)).ToArray();

    public EmailSendRateLimiter() : this(DefaultCapacity)
    {
    }

    public EmailSendRateLimiter(int capacity)
    {
        cache = new BoundedSecurityStateCache<SendState>(capacity);
    }

    public async Task<EmailVerificationSendReservation> ReserveAsync(
        string email, DateTimeOffset now, TimeSpan cooldown, TimeSpan window, int maxSends,
        Func<CancellationToken, Task<EmailVerificationSendReservation>> reserveChallenge,
        CancellationToken ct)
    {
        var key = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(email)));
        var gate = locks[(int)(Convert.ToUInt32(key[..8], 16) % (uint)locks.Length)];
        await gate.WaitAsync(ct);
        try
        {
            var lifetime = window > cooldown ? window : cooldown;
            var isNewState = !cache.TryGet(key, now, lifetime, out var state);
            if (isNewState)
            {
                state = new SendState();
                if (!cache.TrySet(key, state, now, lifetime))
                    throw new InvalidOperationException("Email send limiter capacity has been reached.");
            }

            if (state is null)
                throw new InvalidOperationException("Email send limiter state is unavailable.");
            if (state.CooldownUntil > now)
                return new EmailVerificationSendReservation(EmailVerificationSendStatus.Cooldown,
                    Math.Max(1, (int)Math.Ceiling((state.CooldownUntil - now).TotalSeconds)));

            state.Sends.RemoveAll(sent => now - sent >= window);
            if (state.Sends.Count >= maxSends)
                return new EmailVerificationSendReservation(EmailVerificationSendStatus.LimitReached);

            EmailVerificationSendReservation result;
            try
            {
                // Reserve the challenge first; failed/existing reservations must not
                // consume a send allowance. The stripe lock serializes local callers.
                result = await reserveChallenge(ct);
            }
            catch
            {
                if (isNewState)
                    cache.TryRemove(key, out _);
                throw;
            }

            if (result.Status != EmailVerificationSendStatus.Reserved)
            {
                if (isNewState)
                    cache.TryRemove(key, out _);
                return result;
            }

            state.CooldownUntil = now + cooldown;
            state.Sends.Add(now);
            if (!cache.TrySet(key, state, now, lifetime))
                throw new InvalidOperationException("Email send limiter state expired while reserving a challenge.");
            return result;
        }
        finally
        {
            gate.Release();
        }
    }

    public void Dispose()
    {
        foreach (var gate in locks) gate.Dispose();
    }

    private sealed class SendState
    {
        public DateTimeOffset CooldownUntil { get; set; }
        public List<DateTimeOffset> Sends { get; } = [];
    }
}
