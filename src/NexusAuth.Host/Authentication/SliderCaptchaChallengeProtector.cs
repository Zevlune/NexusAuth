using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Options;
using NexusAuth.Application.Services.Security;

namespace NexusAuth.Host.Authentication;

public sealed record SliderCaptchaChallenge(int TargetOffsetPixels, string Nonce)
{
    public int TargetPositionPixels => TargetOffsetPixels;
}

public sealed record SliderCaptchaChallengeTicket(string Token, string ImageDataUrl, string PieceDataUrl, int PieceTop, int Width, int Height, int PieceSize);

public class SliderCaptchaChallengeProtector : ISliderCaptchaChallengeProtector
{
    private const string Purpose = "NexusAuth.SliderCaptcha.Challenge.v1";

    private readonly ITimeLimitedDataProtector protector;
    private readonly SliderCaptchaOptions options;
    private readonly BoundedSecurityStateCache<bool> consumedChallenges;

    public SliderCaptchaChallengeProtector(
        IDataProtectionProvider dataProtectionProvider,
        IOptions<SliderCaptchaOptions> options)
    {
        protector = dataProtectionProvider
            .CreateProtector(Purpose)
            .ToTimeLimitedDataProtector();
        this.options = options.Value;
        consumedChallenges = new BoundedSecurityStateCache<bool>(
            this.options.ConsumedChallengeCacheCapacity);
    }

    public SliderCaptchaChallengeProtector(IDataProtectionProvider dataProtectionProvider)
        : this(dataProtectionProvider, Options.Create(new SliderCaptchaOptions()))
    {
    }

    public SliderCaptchaChallengeTicket CreateChallenge()
    {
        var edgePaddingPixels = Math.Min(32, options.TrackWidthPixels / 3);
        var targetOffsetPixels = RandomNumberGenerator.GetInt32(
            edgePaddingPixels,
            checked(options.TrackWidthPixels - edgePaddingPixels + 1));
        var challenge = new SliderCaptchaChallenge(targetOffsetPixels, Guid.NewGuid().ToString("N"));
        var images = SliderCaptchaImageRenderer.Render(targetOffsetPixels, options.TrackWidthPixels);
        return new SliderCaptchaChallengeTicket(
            Protect(challenge, TimeSpan.FromSeconds(options.ChallengeLifetimeSeconds)),
            images.BackgroundDataUrl, images.PieceDataUrl, images.PieceTop, images.Width, images.Height, images.PieceSize);
    }

    public string Protect(SliderCaptchaChallenge challenge, TimeSpan lifetime)
    {
        ArgumentNullException.ThrowIfNull(challenge);
        if (lifetime <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(lifetime), "The challenge lifetime must be positive.");

        return protector.Protect(JsonSerializer.Serialize(challenge), lifetime);
    }

    public bool TryUnprotect(string? protectedChallenge, out SliderCaptchaChallenge? challenge)
    {
        challenge = null;
        if (string.IsNullOrWhiteSpace(protectedChallenge))
            return false;

        try
        {
            challenge = JsonSerializer.Deserialize<SliderCaptchaChallenge>(protector.Unprotect(protectedChallenge));
            return challenge is not null
                && !string.IsNullOrWhiteSpace(challenge.Nonce);
        }
        catch (CryptographicException)
        {
            return false;
        }
        catch (JsonException)
        {
            return false;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }

    public bool TryValidate(string? protectedChallenge, int? offsetPixels)
    {
        return TryValidate(protectedChallenge, offsetPixels, out _);
    }

    public bool TryValidate(
        string? protectedChallenge,
        int? offsetPixels,
        out SliderCaptchaChallenge? challenge)
    {
        if (!TryUnprotect(protectedChallenge, out challenge)
            || challenge is null
            || offsetPixels is null)
        {
            return false;
        }

        if (challenge.TargetOffsetPixels < 0
            || challenge.TargetOffsetPixels > options.TrackWidthPixels
            || offsetPixels.Value < 0
            || offsetPixels.Value > options.TrackWidthPixels)
        {
            return false;
        }

        if (Math.Abs(challenge.TargetOffsetPixels - offsetPixels.Value) > options.TolerancePixels)
            return false;

        return consumedChallenges.TryAdd(
            challenge.Nonce,
            true,
            DateTimeOffset.UtcNow,
            TimeSpan.FromSeconds(options.ChallengeLifetimeSeconds));
    }
}
