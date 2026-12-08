using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Caching.Memory;
using NexusAuth.Shared.Email;

namespace NexusAuth.Application.Services.Email;

// Process-local protection. A gateway or shared limiter is needed for a
// deployment-wide limit when multiple hosts accept requests.
public sealed class EmailSendRateLimiter : IDisposable
{
    private readonly MemoryCache cache = new(new MemoryCacheOptions { SizeLimit = 100_000 });
    private readonly SemaphoreSlim[] locks = Enumerable.Range(0, 256).Select(_ => new SemaphoreSlim(1, 1)).ToArray();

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
            cache.TryGetValue(key, out SendState? state);
            state ??= new SendState();
            if (state.CooldownUntil > now)
                return new EmailVerificationSendReservation(EmailVerificationSendStatus.Cooldown,
                    Math.Max(1, (int)Math.Ceiling((state.CooldownUntil - now).TotalSeconds)));

            state.Sends.RemoveAll(sent => now - sent >= window);
            if (state.Sends.Count >= maxSends)
                return new EmailVerificationSendReservation(EmailVerificationSendStatus.LimitReached);

            // Reserve memory before creating a database challenge so a full
            // cache cannot leave behind a challenge for an unsent email.
            if (!cache.TryGetValue(key, out _))
            {
                cache.Set(key, state, new MemoryCacheEntryOptions
                {
                    Size = 1,
                    SlidingExpiration = window > cooldown ? window : cooldown
                });
                if (!cache.TryGetValue(key, out _))
                    throw new InvalidOperationException("Email send limiter capacity has been reached.");
            }

            // Reserve the challenge first; failed/existing reservations must not
            // consume a send allowance. The stripe lock serializes local callers.
            var result = await reserveChallenge(ct);
            if (result.Status != EmailVerificationSendStatus.Reserved)
                return result;

            state.CooldownUntil = now + cooldown;
            state.Sends.Add(now);
            return result;
        }
        finally
        {
            gate.Release();
        }
    }

    public void Dispose()
    {
        cache.Dispose();
        foreach (var gate in locks) gate.Dispose();
    }

    private sealed class SendState
    {
        public DateTimeOffset CooldownUntil { get; set; }
        public List<DateTimeOffset> Sends { get; } = [];
    }
}
