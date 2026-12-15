using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Options;
using NexusAuth.Application.Users;
using NexusAuth.Host.Authentication;
using Xunit;

namespace NexusAuth.Host.IntegrationTests;

public sealed class LoginFlowTests
{
    private const string RfcSecret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    [Fact]
    public void Totp_matches_the_rfc_6238_sha1_vector_truncated_to_six_digits()
    {
        Assert.Equal("287082", TotpAlgorithm.ComputeCode(RfcSecret, 1));
    }

    [Fact]
    public void Totp_accepts_one_adjacent_time_step()
    {
        var timestamp = DateTimeOffset.FromUnixTimeSeconds(59);
        var previousCode = TotpAlgorithm.ComputeCode(RfcSecret, 0);

        Assert.True(TotpAlgorithm.TryFindCounter(RfcSecret, previousCode, timestamp, out var counter));
        Assert.Equal(0, counter);
    }

    [Fact]
    public void Login_flow_rejects_an_unknown_step()
    {
        var options = new LoginFlowOptions
        {
            Steps =
            [
                new() { Type = "password", Requirement = "required" },
                new() { Type = "magic", Requirement = "conditional" },
            ],
        };

        var result = new LoginFlowOptionsValidator().Validate(null, options);

        Assert.True(result.Failed);
    }

    [Fact]
    public void Login_flow_normalizes_configured_step_values()
    {
        var options = new LoginFlowOptions
        {
            Steps =
            [
                new() { Type = " PASSWORD ", Requirement = " REQUIRED " },
                new() { Type = " TOTP ", Requirement = " CONDITIONAL " },
            ],
        };

        options.ApplyDefaults();

        Assert.Equal(LoginFlowRequirements.Conditional, options.FindStep(LoginFlowStepTypes.Totp)?.Requirement);
        Assert.False(new LoginFlowOptionsValidator().Validate(null, options).Failed);
    }

    [Fact]
    public void Remember_me_lifetime_defaults_to_three_days()
    {
        Assert.Equal(3, new LoginFlowOptions().RememberMeLifetimeDays);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(31)]
    public void Login_flow_rejects_an_out_of_range_remember_me_lifetime(int lifetimeDays)
    {
        var options = new LoginFlowOptions
        {
            RememberMeLifetimeDays = lifetimeDays,
            Steps =
            [
                new() { Type = "password", Requirement = "required" },
            ],
        };

        var result = new LoginFlowOptionsValidator().Validate(null, options);

        Assert.True(result.Failed);
    }

    [Fact]
    public void Remembered_authentication_uses_an_absolute_configured_lifetime()
    {
        var issuedAt = new DateTimeOffset(2026, 9, 1, 8, 30, 0, TimeSpan.Zero);
        var options = new LoginFlowOptions
        {
            RememberMeLifetimeDays = 3,
            AllowRememberMe = true,
        };

        var properties = options.CreateAuthenticationProperties(true, issuedAt);

        Assert.True(properties.IsPersistent);
        Assert.Equal(issuedAt, properties.IssuedUtc);
        Assert.Equal(issuedAt.AddDays(3), properties.ExpiresUtc);
        Assert.Equal(false, properties.AllowRefresh);
    }

    [Fact]
    public void Unchecked_remember_me_uses_session_lifetime_and_allows_sliding_refresh()
    {
        var issuedAt = new DateTimeOffset(2026, 9, 1, 8, 30, 0, TimeSpan.Zero);
        var options = new LoginFlowOptions
        {
            SessionLifetimeMinutes = 45,
            AllowRememberMe = true,
        };

        var properties = options.CreateAuthenticationProperties(false, issuedAt);

        Assert.False(properties.IsPersistent);
        Assert.Equal(issuedAt, properties.IssuedUtc);
        Assert.Equal(issuedAt.AddMinutes(45), properties.ExpiresUtc);
        Assert.Null(properties.AllowRefresh);
    }

    [Fact]
    public void Remember_me_is_ignored_when_disabled_by_configuration()
    {
        var issuedAt = new DateTimeOffset(2026, 9, 1, 8, 30, 0, TimeSpan.Zero);
        var options = new LoginFlowOptions
        {
            SessionLifetimeMinutes = 45,
            AllowRememberMe = false,
        };

        var properties = options.CreateAuthenticationProperties(true, issuedAt);

        Assert.False(properties.IsPersistent);
        Assert.Equal(issuedAt.AddMinutes(45), properties.ExpiresUtc);
        Assert.Null(properties.AllowRefresh);
    }

    [Fact]
    public void Pending_login_state_rejects_tampering()
    {
        var protector = new LoginFlowStateProtector(new EphemeralDataProtectionProvider());
        var token = protector.Protect(
            new PendingLoginFlowState(Guid.NewGuid(), "alice", "/", false, 123),
            TimeSpan.FromMinutes(1));
        var tampered = token[..^1] + (token[^1] == 'A' ? 'B' : 'A');

        Assert.False(protector.TryUnprotect(tampered, out _));
    }

    [Fact]
    public void Pending_totp_authorization_uses_an_explicit_deadline_and_factor_state()
    {
        var now = new DateTimeOffset(2030, 1, 2, 12, 34, 56, TimeSpan.Zero);
        var deadline = now.AddMinutes(5);
        var state = new PendingLoginFlowState(
            Guid.NewGuid(),
            "alice",
            null,
            false,
            now.ToUnixTimeSeconds(),
            EnrollmentProtectedSecret: "protected-test-secret",
            TokenEpoch: 0,
            EnrollmentExpiresAtUtcTicks: deadline.UtcTicks,
            EnrollmentFactorState: TotpFactorState.Capture(Array.Empty<Guid>()));

        Assert.True(state.IsEnrollmentAuthorizationValid(deadline.AddTicks(-1)));
        Assert.False(state.IsEnrollmentAuthorizationValid(deadline));
        Assert.False((state with { EnrollmentFactorState = null })
            .IsEnrollmentAuthorizationValid(now));
    }

    [Fact]
    public void Slider_captcha_accepts_the_target_once_and_rejects_replay()
    {
        var protector = new SliderCaptchaChallengeProtector(new EphemeralDataProtectionProvider());
        var token = protector.Protect(new SliderCaptchaChallenge(120, "nonce"), TimeSpan.FromMinutes(1));

        Assert.True(protector.TryValidate(token, 123));
        Assert.False(protector.TryValidate(token, 123));
    }

    [Fact]
    public void Slider_captcha_capacity_exhaustion_fails_closed_without_evicting_consumed_challenges()
    {
        var options = Options.Create(new SliderCaptchaOptions
        {
            ConsumedChallengeCacheCapacity = 2,
            ChallengeLifetimeSeconds = 60
        });
        var protector = new SliderCaptchaChallengeProtector(
            new EphemeralDataProtectionProvider(),
            options);
        var first = protector.Protect(new SliderCaptchaChallenge(120, "first"), TimeSpan.FromMinutes(1));
        var second = protector.Protect(new SliderCaptchaChallenge(120, "second"), TimeSpan.FromMinutes(1));
        var overflow = protector.Protect(new SliderCaptchaChallenge(120, "overflow"), TimeSpan.FromMinutes(1));

        Assert.True(protector.TryValidate(first, 120));
        Assert.True(protector.TryValidate(second, 120));
        Assert.False(protector.TryValidate(overflow, 120));
        Assert.False(protector.TryValidate(first, 120));
        Assert.False(protector.TryValidate(second, 120));
    }

    [Fact]
    public async Task Slider_captcha_concurrent_validation_has_exactly_one_winner()
    {
        var protector = new SliderCaptchaChallengeProtector(new EphemeralDataProtectionProvider());
        var token = protector.Protect(new SliderCaptchaChallenge(120, "concurrent"), TimeSpan.FromMinutes(1));

        var results = await Task.WhenAll(Enumerable.Range(0, 32)
            .Select(_ => Task.Run(() => protector.TryValidate(token, 120))));

        Assert.Single(results, result => result);
        Assert.Equal(31, results.Count(result => !result));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1_000_001)]
    public void Slider_captcha_rejects_out_of_range_consumption_cache_capacity(int capacity)
    {
        var result = new SliderCaptchaOptionsValidator().Validate(null, new SliderCaptchaOptions
        {
            ConsumedChallengeCacheCapacity = capacity
        });

        Assert.True(result.Failed);
        Assert.Contains(result.Failures, failure =>
            failure.Contains(nameof(SliderCaptchaOptions.ConsumedChallengeCacheCapacity), StringComparison.Ordinal));
    }

    [Fact]
    public void Slider_captcha_challenge_exposes_a_png_instead_of_the_target_coordinate()
    {
        var protector = new SliderCaptchaChallengeProtector(new EphemeralDataProtectionProvider());

        var challenge = protector.CreateChallenge();

        const string prefix = "data:image/png;base64,";
        Assert.StartsWith(prefix, challenge.ImageDataUrl);
        var image = Convert.FromBase64String(challenge.ImageDataUrl[prefix.Length..]);
        Assert.Equal(new byte[] { 137, 80, 78, 71, 13, 10, 26, 10 }, image[..8]);
        Assert.InRange(image.Length, 1, 100_000);
        Assert.False(string.IsNullOrWhiteSpace(challenge.Token));
    }

    [Fact]
    public void Slider_captcha_rotates_images_and_returns_a_transparent_puzzle_piece()
    {
        var protector = new SliderCaptchaChallengeProtector(new EphemeralDataProtectionProvider());
        var challenges = Enumerable.Range(0, 6).Select(_ => protector.CreateChallenge()).ToArray();
        Assert.Equal(6, challenges.Select(c => c.ImageDataUrl).Distinct().Count());
        Assert.Equal(6, challenges.Select(c => c.Token).Distinct().Count());
        foreach (var challenge in challenges)
        {
            var piece = Convert.FromBase64String(challenge.PieceDataUrl.Split(',')[1]);
            Assert.Equal(6, piece[25]); // PNG RGBA, rather than an opaque placeholder.
            Assert.InRange(challenge.PieceTop, 0, challenge.Height - challenge.PieceSize);
            Assert.True(protector.TryUnprotect(challenge.Token, out var secret));
            Assert.True(protector.TryValidate(challenge.Token, secret!.TargetOffsetPixels));
            Assert.False(protector.TryValidate(challenge.Token, secret.TargetOffsetPixels));
        }
    }

    [Fact]
    public void Slider_captcha_rejects_a_tampered_token_or_an_offset_outside_tolerance()
    {
        var protector = new SliderCaptchaChallengeProtector(new EphemeralDataProtectionProvider());
        var token = protector.Protect(new SliderCaptchaChallenge(120, "nonce"), TimeSpan.FromMinutes(1));
        var tampered = token[..^1] + (token[^1] == 'A' ? 'B' : 'A');

        Assert.False(protector.TryValidate(tampered, 120));
        Assert.False(protector.TryValidate(token, 126));
    }
}
