using NexusAuth.Application.Services.Email;
using NexusAuth.Shared.Email;
using Xunit;

namespace NexusAuth.Host.IntegrationTests;

public sealed class EmailSendRateLimiterTests
{
    [Fact]
    public async Task Capacity_exhaustion_does_not_reset_existing_send_counts_or_cooldown()
    {
        using var limiter = new EmailSendRateLimiter(capacity: 1);
        var now = new DateTimeOffset(2026, 10, 9, 0, 0, 0, TimeSpan.Zero);
        var window = TimeSpan.FromHours(1);
        var cooldown = TimeSpan.FromSeconds(60);

        for (var send = 0; send < 10; send++)
        {
            now = now.AddSeconds(61);
            var result = await ReserveAsync(limiter, "first@example.test", now, cooldown, window);
            Assert.Equal(EmailVerificationSendStatus.Reserved, result.Status);
        }

        var secondReservationAttempted = false;
        var capacityError = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            limiter.ReserveAsync(
                "second@example.test",
                now,
                cooldown,
                window,
                10,
                _ =>
                {
                    secondReservationAttempted = true;
                    return Task.FromResult(new EmailVerificationSendReservation(
                        EmailVerificationSendStatus.Reserved));
                },
                CancellationToken.None));

        Assert.Equal("Email send limiter capacity has been reached.", capacityError.Message);
        Assert.False(secondReservationAttempted);

        var duringCooldown = await ReserveAsync(
            limiter,
            "first@example.test",
            now.AddSeconds(1),
            cooldown,
            window);
        Assert.Equal(EmailVerificationSendStatus.Cooldown, duringCooldown.Status);
        Assert.Equal(59, duringCooldown.RetryAfterSeconds);

        var limitReached = await ReserveAsync(
            limiter,
            "first@example.test",
            now.AddSeconds(60),
            cooldown,
            window);
        Assert.Equal(EmailVerificationSendStatus.LimitReached, limitReached.Status);
    }

    private static Task<EmailVerificationSendReservation> ReserveAsync(
        EmailSendRateLimiter limiter,
        string email,
        DateTimeOffset now,
        TimeSpan cooldown,
        TimeSpan window) =>
        limiter.ReserveAsync(
            email,
            now,
            cooldown,
            window,
            10,
            _ => Task.FromResult(new EmailVerificationSendReservation(
                EmailVerificationSendStatus.Reserved)),
            CancellationToken.None);
}
