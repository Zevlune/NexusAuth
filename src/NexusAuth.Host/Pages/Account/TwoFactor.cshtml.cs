using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.Options;
using NexusAuth.Application.Users;
using NexusAuth.Domain.AggregateRoots.Users;
using NexusAuth.Host.Authentication;

namespace NexusAuth.Host.Pages.Account;

[Authorize(AuthenticationSchemes = AppWebModule.AuthenticationScheme)]
[ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
public sealed class TwoFactorModel(
    ITotpService totpService,
    ISecondFactorRecoveryService recoveryService,
    IUserService userService,
    ISsoSessionService sessionService,
    IOptions<LoginFlowOptions> flowOptions,
    ILoginFlowStateProtector flowProtector) : PageModel
{
    private readonly LoginFlowOptions _flowOptions = flowOptions.Value;

    [BindProperty]
    public string CurrentPassword { get; set; } = string.Empty;

    [BindProperty]
    public string Code { get; set; } = string.Empty;

    /// <summary>
    /// 现有身份验证器生成的动态码；已启用 TOTP 时，添加或移除身份验证器都必须提供。
    /// </summary>
    [BindProperty]
    public string CurrentTotpCode { get; set; } = string.Empty;

    /// <summary>
    /// 待确认凭据的 Data Protection 密文，仅用于在服务端定位待确认凭据。
    /// 明文密钥与 otpauth 链接始终由服务端重新生成，不接受页面回传。
    /// </summary>
    [BindProperty]
    public string ProtectedEnrollmentSecret { get; set; } = string.Empty;

    /// <summary>
    /// Signed, time-limited authorization for this pending TOTP credential.
    /// </summary>
    [BindProperty]
    public string EnrollmentAuthorization { get; set; } = string.Empty;

    [BindProperty]
    public Guid CredentialId { get; set; }

    public string EnrollmentSecret { get; private set; } = string.Empty;

    public string OtpAuthUri { get; private set; } = string.Empty;

    public bool IsEnabled { get; private set; }

    public bool IsEnrollmentPending { get; private set; }

    public DateTimeOffset? EnrollmentExpiresAt { get; private set; }

    public IReadOnlyList<TotpCredentialSummary> Credentials { get; private set; } = [];
    public IReadOnlyList<string> RecoveryCodes { get; private set; } = [];

    public bool CanDisable => !string.Equals(
        _flowOptions.FindStep(LoginFlowStepTypes.Totp)?.Requirement,
        LoginFlowRequirements.Required,
        StringComparison.OrdinalIgnoreCase);

    public string? ErrorMessage { get; private set; }

    public string? StatusMessage { get; private set; }

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        if (!TryGetUserId(out _))
            return Challenge(AppWebModule.AuthenticationScheme);

        await LoadCredentialsAsync(ct);
        return Page();
    }

    public async Task<IActionResult> OnPostBeginAsync(CancellationToken ct)
    {
        if (!TryGetUserId(out var userId))
            return Challenge(AppWebModule.AuthenticationScheme);

        var verified = await VerifyIdentityAsync(userId, ct);
        if (verified is null)
        {
            await LoadCredentialsAsync(ct);
            return Page();
        }

        var enrollment = await totpService.BeginEnrollmentAsync(verified.User.Id, ct);
        var factorStateAfterBegin = TotpFactorState.Capture(
            await totpService.GetCredentialsAsync(verified.User.Id, ct));
        if (!string.Equals(verified.TotpFactorState, factorStateAfterBegin, StringComparison.Ordinal))
        {
            ErrorMessage = "账号的第二因子在登记期间发生变化，请重新验证后再开始绑定。";
            await LoadCredentialsAsync(ct);
            return Page();
        }

        var authorization = CreateEnrollmentAuthorization(verified, enrollment);
        ShowEnrollment(enrollment, authorization.Token, authorization.ExpiresAt);
        await LoadCredentialsAsync(ct);
        return Page();
    }

    public async Task<IActionResult> OnPostConfirmAsync(CancellationToken ct)
    {
        if (!TryGetUserId(out var userId))
            return Challenge(AppWebModule.AuthenticationScheme);

        await LoadCredentialsAsync(ct);

        var authorization = await GetValidEnrollmentAuthorizationAsync(userId, ct);
        if (authorization is null)
        {
            EnrollmentAuthorization = string.Empty;
            ProtectedEnrollmentSecret = string.Empty;
            Code = string.Empty;
            ErrorMessage = EnrollmentExpiredMessage;
            return Page();
        }

        EnrollmentExpiresAt = FromUtcTicks(authorization.EnrollmentExpiresAtUtcTicks);

        // 中文注释：根据服务端保存的待确认凭据重建密钥和配置链接，避免渲染页面回传的 otpauth（例如 javascript: 链接）。
        var pending = await totpService.FindPendingEnrollmentAsync(
            userId,
            authorization.EnrollmentProtectedSecret!,
            ct);
        if (pending is null)
        {
            ProtectedEnrollmentSecret = string.Empty;
            EnrollmentAuthorization = string.Empty;
            Code = string.Empty;
            ErrorMessage = "The enrollment has expired. Start over.";
            return Page();
        }

        if (!await totpService.ConfirmEnrollmentAsync(
                userId,
                pending.ProtectedSecret,
                Code,
                authorization.TokenEpoch,
                authorization.EnrollmentFactorState,
                ct))
        {
            if (await GetValidEnrollmentAuthorizationAsync(userId, ct) is null)
            {
                EnrollmentAuthorization = string.Empty;
                ProtectedEnrollmentSecret = string.Empty;
                Code = string.Empty;
                ErrorMessage = EnrollmentExpiredMessage;
                return Page();
            }

            ShowEnrollment(pending, EnrollmentAuthorization, EnrollmentExpiresAt.Value);
            Code = string.Empty;
            ModelState.Remove(nameof(Code));
            ErrorMessage = "The code is invalid or the enrollment has expired. Start over if necessary.";
            return Page();
        }

        ProtectedEnrollmentSecret = string.Empty;
        EnrollmentAuthorization = string.Empty;
        Code = string.Empty;
        IsEnrollmentPending = false;
        EnrollmentExpiresAt = null;
        if (!IsEnabled)
            RecoveryCodes = await recoveryService.GenerateCodesAsync(userId, ct);
        await LoadCredentialsAsync(ct);
        StatusMessage = "Authenticator verification is enabled.";
        return Page();
    }

    public async Task<IActionResult> OnPostRecoveryCodesAsync(CancellationToken ct)
    {
        if (!TryGetUserId(out var userId)) return Challenge(AppWebModule.AuthenticationScheme);
        var verified = await VerifyIdentityAsync(userId, ct);
        if (verified is not null && await totpService.IsEnabledAsync(userId, ct))
        {
            RecoveryCodes = await recoveryService.GenerateCodesAsync(userId, ct);
            StatusMessage = "已生成新的单次恢复码，旧恢复码已失效。请立即保存。";
        }
        await LoadCredentialsAsync(ct);
        return Page();
    }

    public async Task<IActionResult> OnPostDisableAsync(CancellationToken ct)
    {
        if (!TryGetUserId(out var userId))
            return Challenge(AppWebModule.AuthenticationScheme);

        if (!CanDisable)
        {
            ErrorMessage = "The active login flow requires TOTP and does not allow it to be disabled.";
            await LoadCredentialsAsync(ct);
            return Page();
        }

        var verified = await VerifyIdentityAsync(userId, ct);
        if (verified is null)
        {
            await LoadCredentialsAsync(ct);
            return Page();
        }

        if (!await totpService.DisableAsync(verified.User.Id, CredentialId, ct))
        {
            ErrorMessage = "The authenticator is no longer available.";
            await LoadCredentialsAsync(ct);
            return Page();
        }
        await sessionService.RevokeAllForUserAsync(verified.User.Id, ct);
        await HttpContext.SignOutAsync(AppWebModule.AuthenticationScheme);
        return RedirectToPage("/Account/Login");
    }

    /// <summary>
    /// 中文注释：按会话中的用户 ID 重新校验当前密码（不使用可能已过期的用户名 Claim），
    /// 已启用身份验证器时还必须提供现有身份验证器的动态码。密码和动态码失败都会计入登录锁定。
    /// </summary>
    private async Task<VerifiedTotpIdentity?> VerifyIdentityAsync(Guid userId, CancellationToken ct)
    {
        var password = CurrentPassword;
        var totpCode = SecondFactorCode.Normalize(CurrentTotpCode);
        CurrentPassword = string.Empty;
        CurrentTotpCode = string.Empty;
        ModelState.Remove(nameof(CurrentPassword));
        ModelState.Remove(nameof(CurrentTotpCode));

        var current = await userService.FindByIdAsync(userId, ct);
        if (current is null)
        {
            ErrorMessage = "Current password is incorrect, or the account is temporarily locked.";
            return null;
        }

        var factorStateBefore = TotpFactorState.Capture(
            await totpService.GetCredentialsAsync(userId, ct));
        var totpEnabled = await totpService.IsEnabledAsync(userId, ct);
        var verified = string.IsNullOrWhiteSpace(password)
            ? null
            : await userService.ValidateCredentialsAsync(current.Username, password, ct);
        if (verified is null || verified.Id != userId)
        {
            ErrorMessage = "Current password is incorrect, or the account is temporarily locked.";
            return null;
        }

        var verifiedTokenInvalidBefore = verified.TokenInvalidBefore;
        if (totpEnabled
            && (string.IsNullOrWhiteSpace(totpCode)
                || !(SecondFactorCode.IsTotp(totpCode)
                    ? await totpService.ValidateAsync(userId, totpCode, ct)
                    : await recoveryService.RedeemAsync(userId, totpCode, ct))))
        {
            ErrorMessage = "动态验证码无效或已经使用。";
            return null;
        }

        var factorStateAfter = TotpFactorState.Capture(
            await totpService.GetCredentialsAsync(userId, ct));
        if (!string.Equals(factorStateBefore, factorStateAfter, StringComparison.Ordinal))
        {
            ErrorMessage = "账号的第二因子在验证期间发生变化，请重新验证。";
            return null;
        }

        var account = await userService.FindByIdAsync(userId, ct);
        if (account is not { IsActive: true }
            || account.TokenInvalidBefore?.UtcTicks != verifiedTokenInvalidBefore?.UtcTicks)
        {
            ErrorMessage = "账号当前不可用或安全状态已变化，请稍后重试。";
            return null;
        }

        return new VerifiedTotpIdentity(verified, factorStateAfter);
    }

    private (string Token, DateTimeOffset ExpiresAt) CreateEnrollmentAuthorization(
        VerifiedTotpIdentity verified,
        TotpEnrollment enrollment)
    {
        var issuedAt = DateTimeOffset.UtcNow;
        var configuredLifetime = TimeSpan.FromMinutes(_flowOptions.PendingStateLifetimeMinutes);
        var pendingLifetime = enrollment.ExpiresAt is { } enrollmentExpiresAt
            ? enrollmentExpiresAt - issuedAt
            : configuredLifetime;
        var lifetime = pendingLifetime < configuredLifetime ? pendingLifetime : configuredLifetime;
        if (lifetime <= TimeSpan.Zero)
            throw new InvalidOperationException("The authenticator enrollment has already expired.");

        var expiresAt = issuedAt.Add(lifetime);
        var state = new PendingLoginFlowState(
            verified.User.Id,
            verified.User.Username,
            ReturnUrl: null,
            RememberMe: false,
            issuedAt.ToUnixTimeSeconds(),
            AuthenticationMethods: "pwd",
            enrollment.ProtectedSecret,
            verified.User.TokenInvalidBefore?.UtcTicks ?? 0,
            expiresAt.UtcTicks,
            verified.TotpFactorState);
        return (flowProtector.Protect(state, lifetime), expiresAt);
    }

    private async Task<PendingLoginFlowState?> GetValidEnrollmentAuthorizationAsync(
        Guid userId,
        CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        if (!flowProtector.TryUnprotect(EnrollmentAuthorization, out var authorization)
            || authorization is null
            || authorization.UserId != userId
            || !authorization.IsEnrollmentAuthorizationValid(now))
            return null;

        var user = await userService.FindByIdAsync(userId, ct);
        if (user is not { IsActive: true }
            || authorization.TokenEpoch != (user.TokenInvalidBefore?.UtcTicks ?? 0))
            return null;

        var currentFactorState = TotpFactorState.Capture(
            await totpService.GetCredentialsAsync(userId, ct));
        return string.Equals(
            currentFactorState,
            authorization.EnrollmentFactorState,
            StringComparison.Ordinal)
            ? authorization
            : null;
    }

    private void ShowEnrollment(
        TotpEnrollment enrollment,
        string authorization,
        DateTimeOffset expiresAt)
    {
        EnrollmentSecret = enrollment.ManualEntryKey;
        ProtectedEnrollmentSecret = enrollment.ProtectedSecret;
        EnrollmentAuthorization = authorization;
        EnrollmentExpiresAt = expiresAt;
        OtpAuthUri = enrollment.OtpauthUri;
        IsEnrollmentPending = true;
    }

    private async Task LoadCredentialsAsync(CancellationToken ct)
    {
        if (TryGetUserId(out var userId))
        {
            Credentials = await totpService.GetCredentialsAsync(userId, ct);
            IsEnabled = Credentials.Any(credential => credential.IsEnabled);
        }
    }

    private bool TryGetUserId(out Guid userId)
    {
        return Guid.TryParse(User.FindFirstValue(ClaimTypes.NameIdentifier), out userId);
    }

    private static DateTimeOffset FromUtcTicks(long? ticks) =>
        ticks.HasValue
            ? new DateTimeOffset(ticks.Value, TimeSpan.Zero)
            : DateTimeOffset.MinValue;

    private sealed record VerifiedTotpIdentity(User User, string TotpFactorState);

    private const string EnrollmentExpiredMessage =
        "登记授权已过期或账号安全状态已变化，请重新验证当前凭据后再绑定。";
}
