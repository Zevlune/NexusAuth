using NexusAuth.Shared.Email;
using System.Text.RegularExpressions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NexusAuth.Application.Services.Email;
using Xunit;

namespace NexusAuth.Host.IntegrationTests;

public sealed class EmailVerificationCodeServiceTests
{
    [Fact]
    public async Task Sends_six_digit_code_normalizes_email_and_consumes_once()
    {
        var fixture = CreateFixture();

        await fixture.Service.SendAsync("  User@Example.Test ", "verify-email", "user-42");

        var message = Assert.Single(fixture.Sender.Messages);
        Assert.Equal("user@example.test", message.To);
        var code = ExtractCode(message.Body);
        Assert.Matches("^\\d{6}$", code);
        Assert.True(await fixture.Service.TryConsumeAsync("USER@example.test", "verify-email", "user-42", code));
        Assert.False(await fixture.Service.TryConsumeAsync("user@example.test", "verify-email", "user-42", code));
    }

    [Fact]
    public async Task Purpose_and_binding_are_part_of_the_challenge()
    {
        var fixture = CreateFixture();
        await fixture.Service.SendAsync("user@example.test", "reset-password", "account-7");
        var code = ExtractCode(Assert.Single(fixture.Sender.Messages).Body);

        Assert.False(await fixture.Service.TryConsumeAsync("user@example.test", "login", "account-7", code));
        Assert.False(await fixture.Service.TryConsumeAsync("user@example.test", "reset-password", "account-8", code));
        Assert.True(await fixture.Service.TryConsumeAsync("user@example.test", "reset-password", "account-7", code));
    }

    [Fact]
    public async Task Cooldown_is_shared_between_purposes_but_challenges_are_isolated()
    {
        var fixture = CreateFixture();
        await fixture.Service.SendAsync("user@example.test", "login", "signin");
        var oldCode = ExtractCode(fixture.Sender.Messages[0].Body);
        var cooldown = await Assert.ThrowsAsync<EmailCodeRequestException>(() =>
            fixture.Service.SendAsync("user@example.test", "verify-email", "account-7"));
        Assert.Equal(60, cooldown.RetryAfterSeconds);
        Assert.False(cooldown.HasValidCode);
        Assert.Contains("60 秒", cooldown.Message);
        Assert.Single(fixture.Sender.Messages);

        fixture.Clock.Advance(TimeSpan.FromSeconds(60));
        await fixture.Service.SendAsync("user@example.test", "verify-email", "account-7");
        var newCode = ExtractCode(fixture.Sender.Messages[1].Body);
        Assert.True(await fixture.Service.TryConsumeAsync("user@example.test", "login", "signin", oldCode));
        Assert.True(await fixture.Service.TryConsumeAsync("user@example.test", "verify-email", "account-7", newCode));
    }

    [Fact]
    public async Task Existing_valid_code_is_reused_instead_of_resending()
    {
        var fixture = CreateFixture();
        await fixture.Service.SendAsync("user@example.test", "login", "signin");
        var oldCode = ExtractCode(fixture.Sender.Messages[0].Body);
        fixture.Clock.Advance(TimeSpan.FromSeconds(60));
        var existing = await Assert.ThrowsAsync<EmailCodeRequestException>(() =>
            fixture.Service.SendAsync("user@example.test", "login", "signin"));

        Assert.Contains("存在有效的验证码", existing.Message);
        Assert.Equal(0, existing.RetryAfterSeconds);
        Assert.True(existing.HasValidCode);
        Assert.Single(fixture.Sender.Messages);
        Assert.True(await fixture.Service.TryConsumeAsync("user@example.test", "login", "signin", oldCode));
    }

    [Fact]
    public async Task Expired_code_can_be_resent_at_five_minute_boundary()
    {
        var fixture = CreateFixture();
        await fixture.Service.SendAsync("user@example.test", "login", "signin");
        var oldCode = ExtractCode(fixture.Sender.Messages[0].Body);
        fixture.Clock.Advance(TimeSpan.FromMinutes(5));

        await fixture.Service.SendAsync("user@example.test", "login", "signin");

        Assert.Equal(2, fixture.Sender.Messages.Count);
        Assert.False(await fixture.Service.TryConsumeAsync("user@example.test", "login", "signin", oldCode));
    }

    [Fact]
    public async Task Consumed_code_can_be_resent_after_cooldown()
    {
        var fixture = CreateFixture();
        await fixture.Service.SendAsync("user@example.test", "login", "signin");
        var code = ExtractCode(fixture.Sender.Messages[0].Body);
        Assert.True(await fixture.Service.TryConsumeAsync("user@example.test", "login", "signin", code));
        fixture.Clock.Advance(TimeSpan.FromSeconds(60));

        await fixture.Service.SendAsync("user@example.test", "login", "signin");

        Assert.Equal(2, fixture.Sender.Messages.Count);
    }

    [Fact]
    public async Task Fifth_wrong_code_invalidates_challenge()
    {
        var fixture = CreateFixture();
        await fixture.Service.SendAsync("user@example.test", "login", "signin");
        var code = ExtractCode(Assert.Single(fixture.Sender.Messages).Body);
        var wrong = code == "000000" ? "000001" : "000000";

        for (var attempt = 0; attempt < 5; attempt++)
            Assert.False(await fixture.Service.TryConsumeAsync("user@example.test", "login", "signin", wrong));

        Assert.False(await fixture.Service.TryConsumeAsync("user@example.test", "login", "signin", code));
        fixture.Clock.Advance(TimeSpan.FromSeconds(60));
        await fixture.Service.SendAsync("user@example.test", "login", "signin");
        Assert.Equal(2, fixture.Sender.Messages.Count);
    }

    [Fact]
    public async Task Challenge_expires_after_five_minutes()
    {
        var fixture = CreateFixture();
        await fixture.Service.SendAsync("user@example.test", "verify-email", "account-7");
        var code = ExtractCode(Assert.Single(fixture.Sender.Messages).Body);
        fixture.Clock.Advance(TimeSpan.FromMinutes(5));

        Assert.False(await fixture.Service.TryConsumeAsync("user@example.test", "verify-email", "account-7", code));
    }

    [Fact]
    public async Task Configured_cooldown_and_lifetime_are_used_for_challenges()
    {
        var fixture = CreateFixture(cooldownSeconds: 120, lifetimeMinutes: 10);
        await fixture.Service.SendAsync("user@example.test", "login", "signin");
        var firstCode = ExtractCode(fixture.Sender.Messages[0].Body);
        Assert.Equal(120, fixture.Service.CooldownSeconds);
        Assert.Equal(10, fixture.Service.LifetimeMinutes);
        Assert.Contains("10 分钟", fixture.Sender.Messages[0].Body);

        var cooldown = await Assert.ThrowsAsync<EmailCodeRequestException>(() =>
            fixture.Service.SendAsync("user@example.test", "login", "signin"));
        Assert.Equal(120, cooldown.RetryAfterSeconds);
        Assert.False(cooldown.HasValidCode);

        fixture.Clock.Advance(TimeSpan.FromMinutes(2));
        var stillValid = await Assert.ThrowsAsync<EmailCodeRequestException>(() =>
            fixture.Service.SendAsync("user@example.test", "login", "signin"));
        Assert.True(stillValid.HasValidCode);
        Assert.Single(fixture.Sender.Messages);

        fixture.Clock.Advance(TimeSpan.FromMinutes(8));
        await fixture.Service.SendAsync("user@example.test", "login", "signin");
        Assert.Equal(2, fixture.Sender.Messages.Count);
        Assert.False(await fixture.Service.TryConsumeAsync("user@example.test", "login", "signin", firstCode));
    }

    [Fact]
    public async Task At_most_ten_messages_per_email_per_hour_across_purposes()
    {
        var fixture = CreateFixture();
        for (var i = 0; i < 10; i++)
        {
            await fixture.Service.SendAsync("user@example.test", i % 2 == 0 ? "login" : "verify-email", $"binding-{i}");
            fixture.Clock.Advance(TimeSpan.FromSeconds(60));
        }

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            fixture.Service.SendAsync("user@example.test", "reset-password", "account-7"));
        Assert.Equal(10, fixture.Sender.Messages.Count);
        fixture.Clock.Advance(TimeSpan.FromMinutes(51));
        await fixture.Service.SendAsync("user@example.test", "reset-password", "account-7");
        Assert.Equal(11, fixture.Sender.Messages.Count);
    }

    [Fact]
    public async Task Send_failure_removes_challenge_but_keeps_cooldown_and_send_quota()
    {
        var fixture = CreateFixture();
        fixture.Sender.Fail = true;

        await Assert.ThrowsAsync<IOException>(() => fixture.Service.SendAsync("user@example.test", "login", "signin"));
        fixture.Sender.Fail = false;
        var cooldown = await Assert.ThrowsAsync<EmailCodeRequestException>(() =>
            fixture.Service.SendAsync("user@example.test", "login", "signin"));
        Assert.Equal(60, cooldown.RetryAfterSeconds);
        Assert.False(cooldown.HasValidCode);
        Assert.False(await fixture.Service.TryConsumeAsync("user@example.test", "login", "signin", "000000"));
        Assert.Single(fixture.Sender.Messages);
    }

    [Fact]
    public async Task Delayed_failure_does_not_remove_a_replacement_challenge()
    {
        var fixture = CreateFixture();
        fixture.Sender.BlockFirstSend = true;
        fixture.Sender.Fail = true;

        var firstSend = fixture.Service.SendAsync("user@example.test", "login", "signin");
        await fixture.Sender.FirstSendStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
        var oldCode = ExtractCode(Assert.Single(fixture.Sender.Messages).Body);

        fixture.Clock.Advance(TimeSpan.FromMinutes(5) + TimeSpan.FromSeconds(1));
        fixture.Sender.Fail = false;
        await fixture.Service.SendAsync("user@example.test", "login", "signin");
        var replacementCode = ExtractCode(fixture.Sender.Messages[1].Body);

        fixture.Sender.ReleaseFirstSend.SetResult();
        await Assert.ThrowsAsync<IOException>(() => firstSend);

        Assert.False(await fixture.Service.TryConsumeAsync("user@example.test", "login", "signin", oldCode));
        Assert.True(await fixture.Service.TryConsumeAsync("user@example.test", "login", "signin", replacementCode));
    }

    [Fact]
    public async Task Cooldown_exception_reports_remaining_seconds()
    {
        var fixture = CreateFixture();
        await fixture.Service.SendAsync("user@example.test", "login", "signin");
        fixture.Clock.Advance(TimeSpan.FromSeconds(17));

        var exception = await Assert.ThrowsAsync<EmailCodeRequestException>(() =>
            fixture.Service.SendAsync("user@example.test", "login", "signin"));

        Assert.Contains("43 秒", exception.Message);
        Assert.Equal(43, exception.RetryAfterSeconds);
        Assert.False(exception.HasValidCode);
        Assert.Single(fixture.Sender.Messages);
    }

    [Fact]
    public async Task Unsupported_purpose_and_invalid_single_address_are_rejected()
    {
        var fixture = CreateFixture();

        await Assert.ThrowsAsync<ArgumentException>(() => fixture.Service.SendAsync("user@example.test", "other", "binding"));
        await Assert.ThrowsAsync<ArgumentException>(() => fixture.Service.SendAsync("a@example.test,b@example.test", "login", "binding"));
        await Assert.ThrowsAsync<ArgumentException>(() => fixture.Service.SendAsync("Name <user@example.test>", "login", "binding"));
        await Assert.ThrowsAsync<ArgumentException>(() => fixture.Service.SendAsync(new string('a', 250) + "@example.test", "login", "binding"));
        Assert.Empty(fixture.Sender.Messages);
    }

    [Theory]
    [InlineData("verify-email", "邮箱绑定")]
    [InlineData("reset-password", "密码找回")]
    [InlineData("login", "登录")]
    public async Task Email_body_describes_purpose_without_leaking_binding(string purpose, string label)
    {
        var fixture = CreateFixture();
        await fixture.Service.SendAsync("user@example.test", purpose, "private-binding-value");
        var message = Assert.Single(fixture.Sender.Messages);

        Assert.Contains(label, message.Body);
        Assert.DoesNotContain("private-binding-value", message.Body);
    }

    [Fact]
    public async Task Disabled_smtp_reports_unavailable_and_does_not_send()
    {
        var fixture = CreateFixture(enabled: false);

        Assert.False(fixture.Service.IsAvailable);
        await Assert.ThrowsAsync<InvalidOperationException>(() => fixture.Service.SendAsync("user@example.test", "login", "signin"));
        Assert.Empty(fixture.Sender.Messages);
    }

    [Fact]
    public async Task Separate_service_instances_share_codes_cooldowns_and_send_limits()
    {
        var fixture = CreateFixture();
        var otherService = fixture.CreateService();

        await fixture.Service.SendAsync("User@Example.Test", "login", "signin");
        var code = ExtractCode(Assert.Single(fixture.Sender.Messages).Body);
        Assert.True(await otherService.TryConsumeAsync("user@example.test", "login", "signin", code));

        var cooldown = await Assert.ThrowsAsync<EmailCodeRequestException>(() =>
            otherService.SendAsync("user@example.test", "verify-email", "account-7"));
        Assert.Equal(60, cooldown.RetryAfterSeconds);

        fixture.Clock.Advance(TimeSpan.FromSeconds(60));
        for (var i = 1; i < 10; i++)
        {
            var service = i % 2 == 0 ? fixture.Service : otherService;
            await service.SendAsync("user@example.test", i % 2 == 0 ? "login" : "verify-email", $"binding-{i}");
            fixture.Clock.Advance(TimeSpan.FromSeconds(60));
        }

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            fixture.Service.SendAsync("user@example.test", "reset-password", "account-7"));
        Assert.Equal(10, fixture.Sender.Messages.Count);
    }

    [Fact]
    public async Task Replacing_service_after_first_send_still_consumes_the_persisted_code()
    {
        var fixture = CreateFixture();
        await fixture.Service.SendAsync("user@example.test", "verify-email", "account-7");
        var code = ExtractCode(Assert.Single(fixture.Sender.Messages).Body);

        var replacement = fixture.CreateService();

        Assert.NotSame(fixture.Service, replacement);
        Assert.True(await replacement.TryConsumeAsync("user@example.test", "verify-email", "account-7", code));
        Assert.False(await fixture.Service.TryConsumeAsync("user@example.test", "verify-email", "account-7", code));
    }

    [Fact]
    public async Task Concurrent_sends_for_one_email_share_local_cooldown()
    {
        var fixture = CreateFixture();
        async Task<bool> Send(int index)
        {
            try
            {
                await fixture.Service.SendAsync("user@example.test", "login", $"binding-{index}");
                return true;
            }
            catch (EmailCodeRequestException)
            {
                return false;
            }
        }

        var results = await Task.WhenAll(Enumerable.Range(0, 16).Select(Send));
        Assert.Single(results, value => value);
        Assert.Single(fixture.Sender.Messages);
    }

    [Fact]
    public async Task Concurrent_consumes_have_exactly_one_winner()
    {
        var fixture = CreateFixture();
        await fixture.Service.SendAsync("user@example.test", "login", "signin");
        var code = ExtractCode(Assert.Single(fixture.Sender.Messages).Body);

        var results = await Task.WhenAll(Enumerable.Range(0, 16)
            .Select(_ => fixture.Service.TryConsumeAsync("user@example.test", "login", "signin", code)));

        Assert.Equal(1, results.Count(result => result));
        Assert.Equal(15, results.Count(result => !result));
    }

    [Fact]
    public async Task Unavailable_shared_store_prevents_sending_or_accepting_codes()
    {
        var sender = new RecordingSender();
        await using var provider = new ServiceCollection()
            .AddSingleton<EmailSendRateLimiter>()
            .AddSingleton<IEmailSender>(sender)
            .AddScoped<IEmailVerificationCodeStore>(_ => throw new IOException("Storage unavailable"))
            .AddSingleton<TimeProvider>(new ManualTimeProvider())
            .BuildServiceProvider();
        var service = CreateService(provider, Options.Create(new SmtpOptions { Enabled = true }));
        await Assert.ThrowsAsync<IOException>(() => service.SendAsync("user@example.test", "login", "signin"));
        Assert.Empty(sender.Messages);
        await Assert.ThrowsAsync<IOException>(() =>
            service.TryConsumeAsync("user@example.test", "login", "signin", "invalid"));
    }

    private static Fixture CreateFixture(bool enabled = true, int cooldownSeconds = 60, int lifetimeMinutes = 5)
    {
        var services = new ServiceCollection();
        var clock = new ManualTimeProvider();
        var options = Options.Create(new SmtpOptions
        {
            Enabled = enabled,
            VerificationCodeCooldownSeconds = cooldownSeconds,
            VerificationCodeLifetimeMinutes = lifetimeMinutes
        });
        var store = new TestEmailVerificationCodeStore();
        var sender = new RecordingSender();
        services.AddSingleton<TimeProvider>(clock);
        services.AddSingleton<IOptions<SmtpOptions>>(options);
        services.AddSingleton<IEmailSender>(sender);
        services.AddSingleton<EmailSendRateLimiter>();
        services.AddScoped<IEmailVerificationCodeStore>(_ => store);
        var provider = services.BuildServiceProvider();
        return new Fixture(
            CreateService(provider, options),
            () => CreateService(provider, options),
            sender,
            clock);
    }

    private static EmailVerificationCodeService CreateService(
        IServiceProvider provider,
        IOptions<SmtpOptions> options) =>
        new(
            provider.GetRequiredService<IServiceScopeFactory>(),
            options,
            provider.GetRequiredService<TimeProvider>());

    private static string ExtractCode(string body)
    {
        var match = Regex.Match(body, @"\b(\d{6})\b");
        Assert.True(match.Success, "The email body should contain one six-digit verification code.");
        return match.Groups[1].Value;
    }

    private sealed record Fixture(
        EmailVerificationCodeService Service,
        Func<EmailVerificationCodeService> CreateService,
        RecordingSender Sender,
        ManualTimeProvider Clock);

    private sealed class RecordingSender : IEmailSender
    {
        private readonly object gate = new();
        public List<RecordedMessage> Messages { get; } = [];
        public bool Fail { get; set; }
        public bool BlockFirstSend { get; set; }
        public TaskCompletionSource FirstSendStarted { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource ReleaseFirstSend { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public async Task SendAsync(string to, string subject, string textBody, CancellationToken ct = default)
        {
            int sendNumber;
            bool fail;
            lock (gate)
            {
                Messages.Add(new RecordedMessage(to, subject, textBody));
                sendNumber = Messages.Count;
                fail = Fail;
            }

            if (sendNumber == 1)
                FirstSendStarted.TrySetResult();
            if (BlockFirstSend && sendNumber == 1)
                await ReleaseFirstSend.Task.ConfigureAwait(false);
            if (fail)
                throw new IOException("Simulated delivery failure.");
        }
    }

    private sealed record RecordedMessage(string To, string Subject, string Body);

    private sealed class ManualTimeProvider : TimeProvider
    {
        private DateTimeOffset utcNow = new(2026, 10, 9, 0, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => utcNow;
        public void Advance(TimeSpan duration) => utcNow += duration;
    }
}
