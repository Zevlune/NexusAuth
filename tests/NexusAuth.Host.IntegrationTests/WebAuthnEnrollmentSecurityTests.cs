using System.Reflection;
using System.Security.Claims;
using System.Text.Json;
using Fido2NetLib;
using Fido2NetLib.Objects;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Abstractions;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.Mvc.Routing;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Options;
using NexusAuth.Application.Services.WebAuthn;
using NexusAuth.Application.Users;
using NexusAuth.Domain.AggregateRoots.Users;
using NexusAuth.Domain.Entities;
using NexusAuth.Host.Authentication;
using NexusAuth.Host.Pages.Account;
using Xunit;

namespace NexusAuth.Host.IntegrationTests;

public sealed class WebAuthnEnrollmentSecurityTests
{
    private const string LegacyPurpose = "WebAuthnNexusAuth.PasskeyEnrollment.v1";
    private const string CurrentPurpose = "WebAuthnNexusAuth.PasskeyEnrollment.v3";
    private static readonly string EmptyTotpFactorState = TotpFactorState.Capture(Array.Empty<Guid>());

    [Fact]
    public void Enrollment_state_round_trips_with_full_security_snapshot()
    {
        var provider = new EphemeralDataProtectionProvider();
        var protector = new WebAuthnEnrollmentStateProtector(provider);
        var userId = Guid.NewGuid();
        var now = new DateTimeOffset(2030, 1, 2, 12, 34, 56, TimeSpan.Zero).AddTicks(123);
        var epoch = new DateTimeOffset(2029, 12, 31, 20, 0, 0, TimeSpan.FromHours(8)).AddTicks(456);
        var state = new WebAuthnEnrollmentState(
            userId,
            epoch,
            now.AddMinutes(5),
            "/account/passkeys",
            EmptyTotpFactorState);

        var token = protector.Protect(state, TimeSpan.FromMinutes(6));

        Assert.True(protector.TryUnprotect(token, out var restored));
        Assert.NotNull(restored);
        Assert.Equal(state, restored);
        Assert.True(restored.IsValidFor(userId, epoch.ToOffset(TimeSpan.FromHours(-5)), now.AddTicks(1)));
    }

    [Fact]
    public void Enrollment_authorization_expires_at_the_exact_deadline()
    {
        var userId = Guid.NewGuid();
        var epoch = DateTimeOffset.UtcNow;
        var deadline = epoch.AddMinutes(5);
        var state = new WebAuthnEnrollmentState(
            userId,
            epoch,
            deadline,
            null,
            EmptyTotpFactorState);

        Assert.True(state.IsValidFor(userId, epoch, deadline.AddTicks(-1)));
        Assert.False(state.IsValidFor(userId, epoch, deadline));
        Assert.False(state.IsValidFor(userId, epoch, deadline.AddTicks(1)));
    }

    [Fact]
    public void Enrollment_authorization_compares_security_epoch_ticks_within_the_same_second()
    {
        var userId = Guid.NewGuid();
        var now = new DateTimeOffset(2030, 1, 2, 12, 34, 56, TimeSpan.Zero);
        var epoch = now.AddTicks(100);
        var advanced = epoch.AddTicks(10);
        var state = new WebAuthnEnrollmentState(
            userId,
            epoch,
            now.AddMinutes(5),
            null,
            EmptyTotpFactorState);

        Assert.Equal(epoch.ToUnixTimeSeconds(), advanced.ToUnixTimeSeconds());
        Assert.False(state.IsValidFor(userId, advanced, now));
        Assert.True(state.IsValidFor(userId, epoch, now));
    }

    [Fact]
    public void Legacy_and_incomplete_enrollment_states_are_rejected()
    {
        var provider = new EphemeralDataProtectionProvider();
        var protector = new WebAuthnEnrollmentStateProtector(provider);
        var userId = Guid.NewGuid();

        var legacyProtector = provider.CreateProtector(LegacyPurpose).ToTimeLimitedDataProtector();
        var legacyToken = legacyProtector.Protect(
            JsonSerializer.Serialize(new { UserId = userId, ReturnUrl = "/account/passkeys" }),
            TimeSpan.FromMinutes(5));
        Assert.False(protector.TryUnprotect(legacyToken, out _));

        var currentProtector = provider.CreateProtector(CurrentPurpose).ToTimeLimitedDataProtector();
        var incompleteToken = currentProtector.Protect(
            JsonSerializer.Serialize(new
            {
                UserId = userId,
                TokenInvalidBefore = (DateTimeOffset?)null,
                ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(5),
                ReturnUrl = "/account/passkeys",
            }),
            TimeSpan.FromMinutes(5));
        Assert.False(protector.TryUnprotect(incompleteToken, out _));
    }

    [Fact]
    public async Task Passkeys_add_captures_the_current_security_state_and_sets_a_five_minute_deadline()
    {
        var protector = new WebAuthnEnrollmentStateProtector(new EphemeralDataProtectionProvider());
        var user = User.Create("alice", "test-password", "Alice");
        var users = new UserStub
        {
            FindResult = user,
            VerifiedResult = user,
        };
        var totp = new TotpStub
        {
            Enabled = true,
            Valid = true,
        };
        var page = new PasskeysModel(
            CreatePasskeyManagementService(),
            users.Service,
            totp.Service,
            protector,
            Options.Create(new WebAuthnOptions { Enabled = true }),
            Options.Create(new LoginFlowOptions()))
        {
            CurrentPassword = "correct",
            TotpCode = "123456",
        };
        ConfigurePage(page, user.Id);
        var startedAt = DateTimeOffset.UtcNow;

        var result = await page.OnPostAddAsync(CancellationToken.None);

        var redirect = Assert.IsType<RedirectToPageResult>(result);
        var token = Assert.IsType<string>(redirect.RouteValues!["token"]);
        Assert.True(protector.TryUnprotect(token, out var enrollment));
        Assert.NotNull(enrollment);
        Assert.Null(enrollment.TokenInvalidBefore);
        Assert.Equal("/account/passkeys", enrollment.ReturnUrl);
        Assert.Equal(TotpFactorState.Capture([totp.CredentialId]), enrollment.TotpFactorState);
        Assert.InRange(enrollment.ExpiresAt, startedAt.AddMinutes(5), DateTimeOffset.UtcNow.AddMinutes(5));
    }

    [Fact]
    public async Task Passkeys_add_rejects_a_security_epoch_change_during_verification()
    {
        var protector = new WebAuthnEnrollmentStateProtector(new EphemeralDataProtectionProvider());
        var user = User.Create("alice", "test-password", "Alice");
        var users = new UserStub
        {
            FindResult = user,
            VerifiedResult = user,
        };
        var totp = new TotpStub
        {
            Enabled = true,
            Valid = true,
            OnValidate = () => user.InvalidateTokens(DateTimeOffset.UtcNow),
        };
        var page = new PasskeysModel(
            CreatePasskeyManagementService(),
            users.Service,
            totp.Service,
            protector,
            Options.Create(new WebAuthnOptions { Enabled = true }),
            Options.Create(new LoginFlowOptions()))
        {
            CurrentPassword = "correct",
            TotpCode = "123456",
        };
        ConfigurePage(page, user.Id);

        var result = await page.OnPostAddAsync(CancellationToken.None);

        Assert.IsType<PageResult>(result);
        Assert.Contains("安全状态已变化", page.ErrorMessage);
    }

    [Fact]
    public async Task Register_success_sets_the_current_epoch_and_a_fifteen_minute_deadline()
    {
        var provider = new EphemeralDataProtectionProvider();
        var protector = new WebAuthnEnrollmentStateProtector(provider);
        var user = User.Create("register-user", "test-password", "Register User", "register@example.test");
        user.InvalidateTokens(DateTimeOffset.UtcNow.AddSeconds(-1));
        var users = new UserStub
        {
            RegisterUserId = user.Id,
            FindResult = user,
            VerifiedResult = user,
        };
        var antiforgery = RecordingProxy.Create<IAntiforgery>((method, _) =>
            method.Name == nameof(IAntiforgery.ValidateRequestAsync)
                ? null
                : throw new NotSupportedException(method.Name));
        var signIn = RecordingProxy.Create<IWebSignInService>((method, _) =>
            method.Name == nameof(IWebSignInService.SignInAsync)
                ? null
                : throw new NotSupportedException(method.Name));
        var slider = RecordingProxy.Create<ISliderCaptchaChallengeProtector>((method, _) =>
            throw new NotSupportedException(method.Name));
        var totp = RecordingProxy.Create<ITotpService>((method, _) => method.Name switch
        {
            nameof(ITotpService.GetCredentialsAsync) =>
                (IReadOnlyList<TotpCredentialSummary>)[],
            _ => throw new NotSupportedException(method.Name),
        });
        var flowProtector = RecordingProxy.Create<ILoginFlowStateProtector>((method, _) =>
            throw new NotSupportedException(method.Name));
        var page = new RegisterModel(
            users.Service,
            signIn,
            antiforgery,
            protector,
            slider,
            Options.Create(new SliderCaptchaOptions()),
            Options.Create(new SelfRegistrationOptions { Enabled = true }),
            Options.Create(new WebAuthnOptions { Enabled = true }),
            Options.Create(new LoginFlowOptions()),
            totp,
            flowProtector)
        {
            Username = "register-user",
            Nickname = "Register User",
            Email = "register@example.test",
            Password = "Password123!",
            ConfirmPassword = "Password123!",
            ReturnUrl = "/account/passkeys",
        };
        ConfigurePage(page);
        var startedAt = DateTimeOffset.UtcNow;

        var result = await page.OnPostAsync(CancellationToken.None);

        var redirect = Assert.IsType<RedirectToPageResult>(result);
        var token = Assert.IsType<string>(redirect.RouteValues!["token"]);
        Assert.True(protector.TryUnprotect(token, out var enrollment));
        Assert.NotNull(enrollment);
        Assert.Equal(user.Id, enrollment.UserId);
        Assert.Equal(user.TokenInvalidBefore, enrollment.TokenInvalidBefore);
        Assert.Equal("/account/passkeys", enrollment.ReturnUrl);
        Assert.Equal(EmptyTotpFactorState, enrollment.TotpFactorState);
        Assert.Null(users.RegisterEmail);
        Assert.InRange(enrollment.ExpiresAt, startedAt.AddMinutes(15), DateTimeOffset.UtcNow.AddMinutes(15));
    }

    [Fact]
    public async Task Get_rejects_an_enrollment_after_the_security_epoch_changes()
    {
        var protector = new WebAuthnEnrollmentStateProtector(new EphemeralDataProtectionProvider());
        var user = User.Create("alice", "test-password", "Alice");
        var state = new WebAuthnEnrollmentState(
            user.Id,
            user.TokenInvalidBefore,
            DateTimeOffset.UtcNow.AddMinutes(5),
            "/account/passkeys",
            EmptyTotpFactorState);
        var token = protector.Protect(state, TimeSpan.FromMinutes(5));
        user.InvalidateTokens(DateTimeOffset.UtcNow);
        var page = CreateEnrollmentPage(
            protector,
            new UserStub { FindResult = user }.Service,
            new WebAuthnStub(),
            principalUserId: user.Id);
        page.Token = token;

        var result = await page.OnGetAsync(CancellationToken.None);

        Assert.IsType<RedirectToPageResult>(result);
    }

    [Fact]
    public async Task Options_rejects_a_changed_epoch_before_creating_a_challenge()
    {
        var protector = new WebAuthnEnrollmentStateProtector(new EphemeralDataProtectionProvider());
        var user = User.Create("alice", "test-password", "Alice");
        var state = new WebAuthnEnrollmentState(
            user.Id,
            user.TokenInvalidBefore,
            DateTimeOffset.UtcNow.AddMinutes(5),
            null,
            EmptyTotpFactorState);
        var token = protector.Protect(state, TimeSpan.FromMinutes(5));
        user.InvalidateTokens(DateTimeOffset.UtcNow);
        var webAuthn = new WebAuthnStub();
        var page = CreateEnrollmentPage(
            protector,
            new UserStub { FindResult = user }.Service,
            webAuthn,
            principalUserId: user.Id);

        var result = await page.OnPostOptionsAsync(
            new PasskeyRegistrationOptionsRequest(token),
            CancellationToken.None);

        AssertInvalidEnrollment(result);
        Assert.Equal(0, webAuthn.CreateChallengeCalls);
    }

    [Fact]
    public async Task Options_rejects_when_totp_is_enabled_after_authorization()
    {
        var protector = new WebAuthnEnrollmentStateProtector(new EphemeralDataProtectionProvider());
        var user = User.Create("alice", "test-password", "Alice");
        var state = new WebAuthnEnrollmentState(
            user.Id,
            user.TokenInvalidBefore,
            DateTimeOffset.UtcNow.AddMinutes(5),
            null,
            EmptyTotpFactorState);
        var token = protector.Protect(state, TimeSpan.FromMinutes(5));
        var webAuthn = new WebAuthnStub();
        var page = CreateEnrollmentPage(
            protector,
            new UserStub { FindResult = user }.Service,
            webAuthn,
            principalUserId: user.Id,
            totp: new TotpStub { Enabled = true });

        var result = await page.OnPostOptionsAsync(
            new PasskeyRegistrationOptionsRequest(token),
            CancellationToken.None);

        AssertInvalidEnrollment(result);
        Assert.Equal(0, webAuthn.CreateChallengeCalls);
    }

    [Fact]
    public async Task Options_allows_another_passkey_when_totp_factor_state_is_unchanged()
    {
        var protector = new WebAuthnEnrollmentStateProtector(new EphemeralDataProtectionProvider());
        var user = User.Create("alice", "test-password", "Alice");
        var state = new WebAuthnEnrollmentState(
            user.Id,
            user.TokenInvalidBefore,
            DateTimeOffset.UtcNow.AddMinutes(5),
            null,
            EmptyTotpFactorState);
        var token = protector.Protect(state, TimeSpan.FromMinutes(5));
        var webAuthn = new WebAuthnStub
        {
            EnabledCredentials =
            [
                WebAuthnCredential.Create(
                    user.Id,
                    [9, 8, 7],
                    [6, 5, 4],
                    0,
                    Guid.NewGuid(),
                    null,
                    isBackupEligible: false,
                    isBackedUp: false),
            ],
        };
        var page = CreateEnrollmentPage(
            protector,
            new UserStub { FindResult = user }.Service,
            webAuthn,
            principalUserId: user.Id);

        var result = await page.OnPostOptionsAsync(
            new PasskeyRegistrationOptionsRequest(token),
            CancellationToken.None);

        Assert.IsType<JsonResult>(result);
        Assert.Equal(1, webAuthn.CreateChallengeCalls);
    }

    [Fact]
    public async Task Options_caps_challenge_expiry_at_the_enrollment_deadline()
    {
        var protector = new WebAuthnEnrollmentStateProtector(new EphemeralDataProtectionProvider());
        var user = User.Create("alice", "test-password", "Alice");
        var deadline = DateTimeOffset.UtcNow.AddSeconds(30);
        var state = new WebAuthnEnrollmentState(
            user.Id,
            user.TokenInvalidBefore,
            deadline,
            null,
            EmptyTotpFactorState);
        var token = protector.Protect(state, TimeSpan.FromMinutes(5));
        var webAuthn = new WebAuthnStub();
        var page = CreateEnrollmentPage(
            protector,
            new UserStub { FindResult = user }.Service,
            webAuthn,
            principalUserId: user.Id);

        var result = await page.OnPostOptionsAsync(
            new PasskeyRegistrationOptionsRequest(token),
            CancellationToken.None);

        Assert.IsType<JsonResult>(result);
        Assert.NotNull(webAuthn.ChallengeExpiresAt);
        Assert.Equal(deadline.UtcTicks, webAuthn.ChallengeExpiresAt.Value.UtcTicks);
    }

    [Fact]
    public async Task Verify_rejects_an_expired_enrollment_without_consuming_a_valid_challenge()
    {
        var now = DateTimeOffset.UtcNow;
        var (page, webAuthn, token) = CreateVerifyPage(
            enrollmentExpiresAt: now.AddSeconds(-1),
            challengeExpiresAt: now.AddMinutes(2));

        var result = await page.OnPostVerifyAsync(
            new PasskeyRegistrationVerificationRequest(
                token,
                "flow-token",
                Credential: null!,
                DisplayName: "Laptop"),
            CancellationToken.None);

        AssertInvalidEnrollment(result);
        Assert.Equal(0, webAuthn.ConsumeChallengeCalls);
    }

    [Fact]
    public async Task Verify_rejects_an_epoch_changed_after_the_challenge_was_created()
    {
        var user = User.Create("alice", "test-password", "Alice");
        var protector = new WebAuthnEnrollmentStateProtector(new EphemeralDataProtectionProvider());
        var now = DateTimeOffset.UtcNow;
        var state = new WebAuthnEnrollmentState(
            user.Id,
            user.TokenInvalidBefore,
            now.AddMinutes(5),
            null,
            EmptyTotpFactorState);
        var token = protector.Protect(state, TimeSpan.FromMinutes(5));
        var challenge = WebAuthnChallenge.Create(
            "flow-token",
            WebAuthnChallenge.RegistrationPurpose,
            user.Id,
            CreateCredentialOptions().ToJson(),
            null,
            false,
            now.AddMinutes(2),
            now);
        var webAuthn = new WebAuthnStub { RegistrationChallenge = challenge };
        user.InvalidateTokens(now);
        var page = CreateEnrollmentPage(
            protector,
            new UserStub { FindResult = user }.Service,
            webAuthn,
            principalUserId: user.Id);

        var result = await page.OnPostVerifyAsync(
            new PasskeyRegistrationVerificationRequest(
                token,
                "flow-token",
                Credential: null!,
                DisplayName: "Laptop"),
            CancellationToken.None);

        AssertInvalidEnrollment(result);
        Assert.Equal(0, webAuthn.ConsumeChallengeCalls);
    }

    [Fact]
    public async Task Verify_rejects_when_totp_is_enabled_after_the_challenge_was_created()
    {
        var user = User.Create("alice", "test-password", "Alice");
        var protector = new WebAuthnEnrollmentStateProtector(new EphemeralDataProtectionProvider());
        var now = DateTimeOffset.UtcNow;
        var state = new WebAuthnEnrollmentState(
            user.Id,
            user.TokenInvalidBefore,
            now.AddMinutes(5),
            null,
            EmptyTotpFactorState);
        var token = protector.Protect(state, TimeSpan.FromMinutes(5));
        var challenge = WebAuthnChallenge.Create(
            "flow-token",
            WebAuthnChallenge.RegistrationPurpose,
            user.Id,
            CreateCredentialOptions().ToJson(),
            null,
            false,
            now.AddMinutes(2),
            now);
        var webAuthn = new WebAuthnStub { RegistrationChallenge = challenge };
        var page = CreateEnrollmentPage(
            protector,
            new UserStub { FindResult = user }.Service,
            webAuthn,
            principalUserId: user.Id,
            totp: new TotpStub { Enabled = true });

        var result = await page.OnPostVerifyAsync(
            new PasskeyRegistrationVerificationRequest(
                token,
                "flow-token",
                Credential: null!,
                DisplayName: "Laptop"),
            CancellationToken.None);

        AssertInvalidEnrollment(result);
        Assert.Equal(0, webAuthn.ConsumeChallengeCalls);
    }

    [Fact]
    public async Task Verify_rejects_a_missing_challenge_independently_of_valid_enrollment_authorization()
    {
        var (page, webAuthn, token) = CreateVerifyPage(
            includeChallenge: false,
            challengeExpiresAt: DateTimeOffset.UtcNow.AddMinutes(2));

        var result = await page.OnPostVerifyAsync(
            new PasskeyRegistrationVerificationRequest(
                token,
                "flow-token",
                Credential: null!,
                DisplayName: "Laptop"),
            CancellationToken.None);

        AssertError(result, "invalid_challenge");
        Assert.Equal(1, webAuthn.ConsumeChallengeCalls);
    }

    [Fact]
    public async Task Verify_rejects_a_different_current_session_user()
    {
        var user = User.Create("alice", "test-password", "Alice");
        var protector = new WebAuthnEnrollmentStateProtector(new EphemeralDataProtectionProvider());
        var state = new WebAuthnEnrollmentState(
            user.Id,
            user.TokenInvalidBefore,
            DateTimeOffset.UtcNow.AddMinutes(5),
            null,
            EmptyTotpFactorState);
        var token = protector.Protect(state, TimeSpan.FromMinutes(5));
        var webAuthn = new WebAuthnStub();
        var page = CreateEnrollmentPage(
            protector,
            new UserStub { FindResult = user }.Service,
            webAuthn,
            principalUserId: Guid.NewGuid());

        var result = await page.OnPostVerifyAsync(
            new PasskeyRegistrationVerificationRequest(
                token,
                "flow-token",
                Credential: null!,
                DisplayName: "Laptop"),
            CancellationToken.None);

        Assert.IsType<ForbidResult>(result);
        Assert.Equal(0, webAuthn.ConsumeChallengeCalls);
    }

    [Fact]
    public async Task Verify_rejects_a_challenge_owned_by_another_user()
    {
        var (page, _, token) = CreateVerifyPage(
            challengeUserId: Guid.NewGuid(),
            challengeExpiresAt: DateTimeOffset.UtcNow.AddMinutes(2));

        var result = await page.OnPostVerifyAsync(
            new PasskeyRegistrationVerificationRequest(
                token,
                "flow-token",
                Credential: null!,
                DisplayName: "Laptop"),
            CancellationToken.None);

        AssertError(result, "invalid_challenge");
    }

    [Fact]
    public async Task Verify_rejects_a_challenge_that_outlives_the_enrollment_deadline()
    {
        var now = DateTimeOffset.UtcNow;
        var enrollmentDeadline = now.AddMinutes(5);
        var (page, _, token) = CreateVerifyPage(
            enrollmentExpiresAt: enrollmentDeadline,
            challengeExpiresAt: enrollmentDeadline.AddTicks(1));

        var result = await page.OnPostVerifyAsync(
            new PasskeyRegistrationVerificationRequest(
                token,
                "flow-token",
                Credential: null!,
                DisplayName: "Laptop"),
            CancellationToken.None);

        AssertError(result, "invalid_challenge");
    }

    [Fact]
    public async Task Verify_validates_against_the_original_challenge_options()
    {
        var fido = new FidoStub
        {
            VerificationFailure = new Fido2VerificationException("Original options did not match."),
        };
        var (page, webAuthn, token) = CreateVerifyPage(fido: fido);

        var result = await page.OnPostVerifyAsync(
            new PasskeyRegistrationVerificationRequest(
                token,
                "flow-token",
                Credential: null!,
                DisplayName: "Laptop"),
            CancellationToken.None);

        AssertError(result, "invalid_credential");
        Assert.NotNull(fido.OriginalOptions);
        Assert.NotNull(webAuthn.RegistrationChallenge);
        Assert.Equal(
            CredentialCreateOptions.FromJson(webAuthn.RegistrationChallenge.OptionsJson).Challenge,
            fido.OriginalOptions.Challenge);
        Assert.False(webAuthn.RegisterCalled);
    }

    [Fact]
    public async Task Verify_returns_invalid_enrollment_when_the_conditional_insert_rejects_the_epoch()
    {
        var user = User.Create("alice", "test-password", "Alice");
        user.InvalidateTokens(DateTimeOffset.UtcNow.AddSeconds(-1));
        var epoch = user.TokenInvalidBefore;
        var now = DateTimeOffset.UtcNow;
        var (page, webAuthn, token) = CreateVerifyPage(
            user,
            challengeExpiresAt: now.AddMinutes(2));
        webAuthn.RegistrationSucceeds = false;

        var result = await page.OnPostVerifyAsync(
            new PasskeyRegistrationVerificationRequest(
                token,
                "flow-token",
                Credential: null!,
                DisplayName: "Laptop"),
            CancellationToken.None);

        AssertInvalidEnrollment(result);
        Assert.True(webAuthn.RegisterCalled);
        Assert.Equal(epoch!.Value.UtcTicks, webAuthn.ExpectedTokenInvalidBefore!.Value.UtcTicks);
        Assert.NotNull(webAuthn.ExpectedAuthorizationExpiresAt);
        Assert.True(webAuthn.ExpectedAuthorizationExpiresAt > DateTimeOffset.UtcNow);
        Assert.Equal(1, webAuthn.ConsumeChallengeCalls);
    }

    [Fact]
    public async Task Verify_passes_the_authorized_totp_ids_to_registration()
    {
        var totp = new TotpStub { Enabled = true };
        var (page, webAuthn, token) = CreateVerifyPage(totp: totp);

        var result = await page.OnPostVerifyAsync(
            new PasskeyRegistrationVerificationRequest(token, "flow-token", Credential: null!, DisplayName: "Laptop"),
            CancellationToken.None);

        Assert.IsType<JsonResult>(result);
        Assert.Equal(new[] { totp.CredentialId }, webAuthn.ExpectedTotpCredentialIds);
    }

    private static (PasskeyEnrollmentModel Page, WebAuthnStub WebAuthn, string Token) CreateVerifyPage(
        User? user = null,
        Guid? challengeUserId = null,
        DateTimeOffset? enrollmentExpiresAt = null,
        DateTimeOffset? challengeExpiresAt = null,
        WebAuthnChallenge? registrationChallenge = null,
        bool includeChallenge = true,
        FidoStub? fido = null,
        TotpStub? totp = null)
    {
        user ??= User.Create("alice", "test-password", "Alice");
        var protector = new WebAuthnEnrollmentStateProtector(new EphemeralDataProtectionProvider());
        var now = DateTimeOffset.UtcNow;
        var enrollmentDeadline = enrollmentExpiresAt ?? now.AddMinutes(5);
        var state = new WebAuthnEnrollmentState(
            user.Id,
            user.TokenInvalidBefore,
            enrollmentDeadline,
            null,
            TotpFactorState.Capture(totp is { Enabled: true } ? [totp.CredentialId] : []));
        var token = protector.Protect(state, TimeSpan.FromMinutes(6));
        var challengeDeadline = challengeExpiresAt ?? now.AddMinutes(2);
        var challenge = includeChallenge
            ? registrationChallenge ?? WebAuthnChallenge.Create(
                "flow-token",
                WebAuthnChallenge.RegistrationPurpose,
                challengeUserId ?? user.Id,
                CreateCredentialOptions().ToJson(),
                null,
                false,
                challengeDeadline,
                now)
            : null;
        var webAuthn = new WebAuthnStub { RegistrationChallenge = challenge };
        var page = CreateEnrollmentPage(
            protector,
            new UserStub { FindResult = user }.Service,
            webAuthn,
            principalUserId: user.Id,
            fido: fido,
            totp: totp);
        return (page, webAuthn, token);
    }

    private static PasskeyEnrollmentModel CreateEnrollmentPage(
        IWebAuthnEnrollmentStateProtector protector,
        IUserService users,
        WebAuthnStub webAuthn,
        Guid principalUserId,
        FidoStub? fido = null,
        TotpStub? totp = null)
    {
        var page = new PasskeyEnrollmentModel(
            protector,
            (fido ?? new FidoStub()).Service,
            users,
            webAuthn.Service,
            Options.Create(new WebAuthnOptions
            {
                Enabled = true,
                ChallengeLifetimeSeconds = 300,
            }),
            (totp ?? new TotpStub()).Service);
        ConfigurePage(page, principalUserId);
        return page;
    }

    private static void ConfigurePage(PageModel page, Guid? principalUserId = null)
    {
        var httpContext = new DefaultHttpContext();
        if (principalUserId.HasValue)
        {
            httpContext.User = new ClaimsPrincipal(new ClaimsIdentity(
                [new Claim(ClaimTypes.NameIdentifier, principalUserId.Value.ToString())],
                "test"));
        }

        page.PageContext = new PageContext { HttpContext = httpContext };
        page.Url = new UrlHelper(new ActionContext(httpContext, new RouteData(), new PageActionDescriptor()));
    }

    private static IPasskeyManagementService CreatePasskeyManagementService() =>
        RecordingProxy.Create<IPasskeyManagementService>((method, _) =>
            method.Name == nameof(IPasskeyManagementService.GetAsync)
                ? (IReadOnlyList<WebAuthnCredentialSummary>)[]
                : throw new NotSupportedException(method.Name));

    private static CredentialCreateOptions CreateCredentialOptions() => new()
    {
        Rp = new PublicKeyCredentialRpEntity("localhost", "NexusAuth Test"),
        User = new Fido2User
        {
            Id = Guid.NewGuid().ToByteArray(),
            Name = "alice",
            DisplayName = "Alice",
        },
        Challenge = [1, 2, 3, 4],
        PubKeyCredParams = [PubKeyCredParam.ES256],
        AuthenticatorSelection = new AuthenticatorSelection(),
    };

    private static RegisteredPublicKeyCredential CreateRegisteredCredential() => new()
    {
        Type = PublicKeyCredentialType.PublicKey,
        Id = [1, 2, 3],
        PublicKey = [4, 5, 6],
        Transports = [],
        SignCount = 0,
        IsBackupEligible = true,
        IsBackedUp = true,
        AaGuid = Guid.NewGuid(),
    };

    private static void AssertInvalidEnrollment(IActionResult result)
    {
        var badRequest = Assert.IsType<BadRequestObjectResult>(result);
        AssertError(badRequest, "invalid_enrollment");
    }

    private static void AssertError(IActionResult result, string expectedError)
    {
        if (result is BadRequestObjectResult badRequest)
            AssertError(badRequest, expectedError);
        else
            Assert.Fail($"Expected a bad request with error '{expectedError}', but received {result.GetType().Name}.");
    }

    private static void AssertError(BadRequestObjectResult result, string expectedError)
    {
        using var document = JsonDocument.Parse(JsonSerializer.Serialize(result.Value));
        Assert.Equal(expectedError, document.RootElement.GetProperty("error").GetString());
    }

    private sealed class UserStub
    {
        public Guid RegisterUserId { get; init; } = Guid.NewGuid();
        public User? FindResult { get; init; }
        public User? VerifiedResult { get; init; }
        public string? RegisterEmail { get; private set; }

        public IUserService Service { get; }

        public UserStub()
        {
            Service = RecordingProxy.Create<IUserService>((method, args) => method.Name switch
            {
                nameof(IUserService.RegisterAsync) => Register(args!),
                nameof(IUserService.FindByIdAsync) => FindResult,
                nameof(IUserService.ValidateCredentialsAsync) => VerifiedResult ?? FindResult,
                nameof(IUserService.ChangePasswordAsync) => null,
                _ => throw new NotSupportedException(method.Name),
            });
        }

        private Guid Register(object[] args)
        {
            RegisterEmail = (string?)args[3];
            return RegisterUserId;
        }
    }

    private sealed class TotpStub
    {
        public bool Enabled { get; init; }
        public bool Valid { get; init; }
        public Action? OnValidate { get; init; }
        public Guid CredentialId { get; init; } = Guid.NewGuid();

        public ITotpService Service { get; }

        public TotpStub()
        {
            Service = RecordingProxy.Create<ITotpService>((method, _) => method.Name switch
            {
                nameof(ITotpService.IsEnabledAsync) => Enabled,
                nameof(ITotpService.ValidateAsync) => Validate(),
                nameof(ITotpService.GetCredentialsAsync) => Credentials(),
                _ => throw new NotSupportedException(method.Name),
            });
        }

        private bool Validate()
        {
            OnValidate?.Invoke();
            return Valid;
        }

        private IReadOnlyList<TotpCredentialSummary> Credentials() =>
            Enabled
                ? [new TotpCredentialSummary(CredentialId, "Authenticator", true, DateTimeOffset.UtcNow)]
                : [];
    }

    private sealed class WebAuthnStub
    {
        public WebAuthnChallenge? RegistrationChallenge { get; init; }
        public IReadOnlyList<WebAuthnCredential> EnabledCredentials { get; init; } = [];
        public bool RegistrationSucceeds { get; set; } = true;
        public int CreateChallengeCalls { get; private set; }
        public int ConsumeChallengeCalls { get; private set; }
        public DateTimeOffset? ChallengeExpiresAt { get; private set; }
        public bool RegisterCalled { get; private set; }
        public DateTimeOffset? ExpectedTokenInvalidBefore { get; private set; }
        public DateTimeOffset? ExpectedAuthorizationExpiresAt { get; private set; }
        public IReadOnlyCollection<Guid>? ExpectedTotpCredentialIds { get; private set; }

        public IWebAuthnService Service { get; }

        public WebAuthnStub()
        {
            Service = RecordingProxy.Create<IWebAuthnService>((method, args) => method.Name switch
            {
                nameof(IWebAuthnService.GetEnabledCredentialsAsync) =>
                    EnabledCredentials,
                nameof(IWebAuthnService.CreateRegistrationChallengeAsync) => CreateChallenge(args!),
                nameof(IWebAuthnService.ConsumeRegistrationChallengeAsync) => ConsumeChallenge(),
                nameof(IWebAuthnService.FindCredentialAsync) => null,
                nameof(IWebAuthnService.RegisterCredentialAsync) => Register(args!),
                nameof(IWebAuthnService.CreateAuthenticationChallengeAsync) =>
                    throw new NotSupportedException(method.Name),
                nameof(IWebAuthnService.ConsumeAuthenticationChallengeAsync) =>
                    throw new NotSupportedException(method.Name),
                nameof(IWebAuthnService.CompleteAuthenticationAsync) =>
                    throw new NotSupportedException(method.Name),
                _ => throw new NotSupportedException(method.Name),
            });
        }

        private string CreateChallenge(object?[] args)
        {
            CreateChallengeCalls++;
            ChallengeExpiresAt = (DateTimeOffset)args[3]!;
            return "flow-token";
        }

        private WebAuthnChallenge? ConsumeChallenge()
        {
            ConsumeChallengeCalls++;
            return RegistrationChallenge;
        }

        private bool Register(object?[] args)
        {
            RegisterCalled = true;
            ExpectedTokenInvalidBefore = (DateTimeOffset?)args[1];
            ExpectedAuthorizationExpiresAt = (DateTimeOffset)args[2]!;
            ExpectedTotpCredentialIds = (IReadOnlyCollection<Guid>)args[3]!;
            return RegistrationSucceeds;
        }
    }

    private sealed class FidoStub
    {
        public Fido2VerificationException? VerificationFailure { get; init; }
        public CredentialCreateOptions? OriginalOptions { get; private set; }
        public IFido2 Service { get; }

        public FidoStub()
        {
            Service = RecordingProxy.Create<IFido2>((method, _) => method.Name switch
            {
                nameof(IFido2.RequestNewCredential) => CreateCredentialOptions(),
                nameof(IFido2.MakeNewCredentialAsync) => MakeNewCredential(_!),
                nameof(IFido2.GetAssertionOptions) => throw new NotSupportedException(method.Name),
                nameof(IFido2.MakeAssertionAsync) => throw new NotSupportedException(method.Name),
                _ => throw new NotSupportedException(method.Name),
            });
        }

        private RegisteredPublicKeyCredential MakeNewCredential(object?[] args)
        {
            OriginalOptions = ((MakeNewCredentialParams)args[0]!).OriginalOptions;
            if (VerificationFailure is not null)
                throw VerificationFailure;

            return CreateRegisteredCredential();
        }
    }

    private class RecordingProxy : DispatchProxy
    {
        private Func<MethodInfo, object?[]?, object?> handler = null!;

        public static T Create<T>(Func<MethodInfo, object?[]?, object?> handler) where T : class
        {
            var proxy = DispatchProxy.Create<T, RecordingProxy>();
            ((RecordingProxy)(object)proxy).handler = handler;
            return proxy;
        }

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
        {
            ArgumentNullException.ThrowIfNull(targetMethod);
            var result = handler(targetMethod, args);
            if (targetMethod.ReturnType == typeof(Task))
                return Task.CompletedTask;
            if (targetMethod.ReturnType.IsGenericType
                && targetMethod.ReturnType.GetGenericTypeDefinition() == typeof(Task<>))
            {
                var resultType = targetMethod.ReturnType.GetGenericArguments()[0];
                return typeof(Task).GetMethod(nameof(Task.FromResult))!.MakeGenericMethod(resultType).Invoke(null, [result]);
            }

            return result;
        }
    }
}
