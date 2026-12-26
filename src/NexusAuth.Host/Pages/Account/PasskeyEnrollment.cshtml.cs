using System.Text.Json;
using Fido2NetLib;
using Fido2NetLib.Objects;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.Options;
using NexusAuth.Application.Services.WebAuthn;
using NexusAuth.Application.Users;
using NexusAuth.Host.Authentication;
using System.Security.Claims;
using NexusAuth.Domain.AggregateRoots.Users;

namespace NexusAuth.Host.Pages.Account;

[Authorize(AuthenticationSchemes = AppWebModule.AuthenticationScheme)]
public sealed class PasskeyEnrollmentModel(
    IWebAuthnEnrollmentStateProtector enrollmentStateProtector,
    IFido2 fido2,
    IUserService userService,
    IWebAuthnService webAuthnService,
    IOptions<WebAuthnOptions> webAuthnOptions,
    ITotpService totpService) : PageModel
{
    private readonly WebAuthnOptions _webAuthnOptions = webAuthnOptions.Value;

    [BindProperty(SupportsGet = true)]
    public string? Token { get; set; }

    public string SkipUrl { get; private set; } = "/account";

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        Response.Headers.CacheControl = "no-store, no-cache, must-revalidate";
        Response.Headers.Pragma = "no-cache";

        var authorization = await ValidateEnrollmentAuthorizationAsync(Token, ct);
        if (authorization.Status == EnrollmentAuthorizationStatus.Forbidden)
            return Forbid(AppWebModule.AuthenticationScheme);
        if (authorization.Status != EnrollmentAuthorizationStatus.Authorized)
            return RedirectToPage("/Account/Register");

        SkipUrl = GetPostRegistrationUrl(authorization.Enrollment!.ReturnUrl);
        if (!_webAuthnOptions.Enabled)
            return Redirect(SkipUrl);

        return Page();
    }

    public async Task<IActionResult> OnPostOptionsAsync(
        [FromBody] PasskeyRegistrationOptionsRequest request,
        CancellationToken ct)
    {
        if (!_webAuthnOptions.Enabled)
            return NotFound();

        var authorization = await ValidateEnrollmentAuthorizationAsync(request.EnrollmentToken, ct);
        if (authorization.Status == EnrollmentAuthorizationStatus.Forbidden)
            return Forbid(AppWebModule.AuthenticationScheme);
        if (authorization.Status != EnrollmentAuthorizationStatus.Authorized)
            return InvalidEnrollment();

        var enrollment = authorization.Enrollment!;
        var user = authorization.User!;

        var existingCredentials = await webAuthnService.GetEnabledCredentialsAsync(user.Id, ct);
        var options = fido2.RequestNewCredential(new RequestNewCredentialParams
        {
            User = new Fido2User { Id = user.Id.ToByteArray(), Name = user.Username, DisplayName = user.Nickname },
            ExcludeCredentials = existingCredentials.Select(credential => new PublicKeyCredentialDescriptor(credential.CredentialId)).ToArray(),
            AuthenticatorSelection = new AuthenticatorSelection
            {
                ResidentKey = ResidentKeyRequirement.Required,
                UserVerification = _webAuthnOptions.UserVerification,
            },
            AttestationPreference = AttestationConveyancePreference.None,
        });
        var flowToken = await webAuthnService.CreateRegistrationChallengeAsync(
            user.Id,
            JsonSerializer.Serialize(options),
            enrollment.ReturnUrl,
            Min(
                authorization.ValidatedAt.AddSeconds(_webAuthnOptions.ChallengeLifetimeSeconds),
                enrollment.ExpiresAt),
            ct);

        return new JsonResult(new { flowToken, publicKey = options });
    }

    public async Task<IActionResult> OnPostVerifyAsync(
        [FromBody] PasskeyRegistrationVerificationRequest request,
        CancellationToken ct)
    {
        if (!_webAuthnOptions.Enabled)
            return NotFound();

        var authorization = await ValidateEnrollmentAuthorizationAsync(request.EnrollmentToken, ct);
        if (authorization.Status == EnrollmentAuthorizationStatus.Forbidden)
            return Forbid(AppWebModule.AuthenticationScheme);
        if (authorization.Status != EnrollmentAuthorizationStatus.Authorized)
            return InvalidEnrollment();

        if (request.DisplayName?.Trim().Length > 128)
            return BadRequest(new { error = "invalid_name", error_description = "Passkey 名称不能超过 128 个字符。" });

        var enrollment = authorization.Enrollment!;
        var state = await webAuthnService.ConsumeRegistrationChallengeAsync(
            request.FlowToken,
            DateTimeOffset.UtcNow,
            ct);
        if (state is null || !state.UserId.HasValue)
            return BadRequest(new { error = "invalid_challenge", error_description = "The passkey request expired or was already used." });
        if (state.UserId.Value != enrollment.UserId
            || state.ExpiresAt.UtcTicks > enrollment.ExpiresAt.UtcTicks)
            return BadRequest(new { error = "invalid_challenge", error_description = "The passkey request does not match this enrollment." });

        var options = JsonSerializer.Deserialize<CredentialCreateOptions>(state.OptionsJson);
        if (options is null)
            return StatusCode(StatusCodes.Status500InternalServerError, new { error = "server_error" });

        try
        {
            var result = await fido2.MakeNewCredentialAsync(new MakeNewCredentialParams
            {
                AttestationResponse = request.Credential,
                OriginalOptions = options,
                IsCredentialIdUniqueToUserCallback = async (input, cancellationToken) =>
                    await webAuthnService.FindCredentialAsync(input.CredentialId, cancellationToken) is null,
            }, ct);

            // The FIDO2 verification can take long enough for another tab to
            // enable TOTP. Recheck the signed factor state immediately before
            // persisting the credential.
            authorization = await ValidateEnrollmentAuthorizationAsync(request.EnrollmentToken, ct);
            if (authorization.Status == EnrollmentAuthorizationStatus.Forbidden)
                return Forbid(AppWebModule.AuthenticationScheme);
            if (authorization.Status != EnrollmentAuthorizationStatus.Authorized)
                return InvalidEnrollment();
            enrollment = authorization.Enrollment!;

            var registered = await webAuthnService.RegisterCredentialAsync(
                new WebAuthnCredentialRegistration(
                    enrollment.UserId,
                    result.Id,
                    result.PublicKey,
                    result.SignCount,
                    result.AaGuid,
                    result.Transports.Select(value => value.ToString()).ToArray(),
                    result.IsBackupEligible,
                    result.IsBackedUp,
                    request.DisplayName),
                enrollment.TokenInvalidBefore,
                enrollment.ExpiresAt,
                authorization.TotpCredentialIds!,
                ct);
            if (!registered)
                return InvalidEnrollment();
        }
        catch (Fido2VerificationException exception)
        {
            return BadRequest(new { error = "invalid_credential", error_description = exception.Message });
        }

        var redirectUrl = !string.IsNullOrWhiteSpace(enrollment.ReturnUrl) && Url.IsLocalUrl(enrollment.ReturnUrl)
            ? enrollment.ReturnUrl
            : "/account?passkeyRegistered=1";
        return new JsonResult(new { redirectUrl });
    }

    private string GetPostRegistrationUrl(string? returnUrl) =>
        !string.IsNullOrWhiteSpace(returnUrl) && Url.IsLocalUrl(returnUrl)
            ? returnUrl
            : "/account";

    private bool TryGetCurrentUserId(out Guid userId) =>
        Guid.TryParse(User.FindFirstValue(ClaimTypes.NameIdentifier), out userId) && userId != Guid.Empty;

    private async Task<EnrollmentAuthorization> ValidateEnrollmentAuthorizationAsync(
        string? token,
        CancellationToken ct)
    {
        var validatedAt = DateTimeOffset.UtcNow;
        if (!enrollmentStateProtector.TryUnprotect(token, out var enrollment) || enrollment is null)
            return new EnrollmentAuthorization(EnrollmentAuthorizationStatus.Invalid, null, null, validatedAt);

        if (!TryGetCurrentUserId(out var currentUserId) || currentUserId != enrollment.UserId)
            return new EnrollmentAuthorization(EnrollmentAuthorizationStatus.Forbidden, enrollment, null, validatedAt);

        var user = await userService.FindByIdAsync(enrollment.UserId, ct);
        if (user is not { IsActive: true }
            || !enrollment.IsValidFor(user.Id, user.TokenInvalidBefore, validatedAt))
            return new EnrollmentAuthorization(EnrollmentAuthorizationStatus.Invalid, enrollment, user, validatedAt);

        if (string.IsNullOrWhiteSpace(enrollment.TotpFactorState))
            return new EnrollmentAuthorization(EnrollmentAuthorizationStatus.Invalid, enrollment, user, validatedAt);

        var credentialIds = (await totpService.GetCredentialsAsync(enrollment.UserId, ct))
            .Where(credential => credential.IsEnabled)
            .Select(credential => credential.Id)
            .ToArray();
        var currentFactorState = TotpFactorState.Capture(credentialIds);
        if (!string.Equals(
                currentFactorState,
                enrollment.TotpFactorState,
                StringComparison.Ordinal))
            return new EnrollmentAuthorization(EnrollmentAuthorizationStatus.Invalid, enrollment, user, validatedAt);

        return new EnrollmentAuthorization(EnrollmentAuthorizationStatus.Authorized, enrollment, user, validatedAt, credentialIds);
    }

    private BadRequestObjectResult InvalidEnrollment() =>
        BadRequest(new { error = "invalid_enrollment", error_description = "The passkey enrollment authorization is no longer valid." });

    private static DateTimeOffset Min(DateTimeOffset first, DateTimeOffset second) =>
        first <= second ? first : second;

    private enum EnrollmentAuthorizationStatus
    {
        Authorized,
        Invalid,
        Forbidden,
    }

    private sealed record EnrollmentAuthorization(
        EnrollmentAuthorizationStatus Status,
        WebAuthnEnrollmentState? Enrollment,
        User? User,
        DateTimeOffset ValidatedAt,
        Guid[]? TotpCredentialIds = null);
}
