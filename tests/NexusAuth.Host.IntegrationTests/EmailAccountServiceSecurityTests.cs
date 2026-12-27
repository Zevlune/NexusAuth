using NexusAuth.Shared.Email;
using Microsoft.EntityFrameworkCore.Metadata;
using System.Reflection;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NexusAuth.Application.Services.Security;
using NexusAuth.Application.Services.Sessions;
using NexusAuth.Application.Services.Tokens;
using NexusAuth.Application.Users;
using NexusAuth.Domain.AggregateRoots.Users;
using NexusAuth.Domain.Repositories;
using NexusAuth.Application.Services.Email;
using Npgsql;
using Xunit;

namespace NexusAuth.Host.IntegrationTests;

public sealed class EmailAccountServiceSecurityTests
{
    [Fact]
    public void Binding_distinguishes_epoch_revisions_within_the_same_second()
    {
        var fixture = new Fixture();
        var instant = new DateTimeOffset(2026, 12, 9, 6, 30, 15, TimeSpan.Zero).AddTicks(4_000_000);

        fixture.User.InvalidateTokens(instant);
        var firstEpoch = fixture.User.TokenInvalidBefore!.Value;
        var firstBinding = EmailAccountService.Binding(fixture.User);

        fixture.User.InvalidateTokens(instant);
        var secondEpoch = fixture.User.TokenInvalidBefore!.Value;
        var secondBinding = EmailAccountService.Binding(fixture.User);

        Assert.Equal(firstEpoch.ToUnixTimeSeconds(), secondEpoch.ToUnixTimeSeconds());
        Assert.NotEqual(firstEpoch.UtcTicks, secondEpoch.UtcTicks);
        Assert.NotEqual(firstBinding, secondBinding);
    }

    [Fact]
    public void Binding_treats_utc_and_offset_representations_of_the_same_instant_as_equal()
    {
        var fixture = new Fixture();
        var instant = new DateTimeOffset(2026, 12, 9, 14, 30, 15, TimeSpan.FromHours(8))
            .AddTicks(1_234_560);
        fixture.User.InvalidateTokens(instant);
        var utcBinding = EmailAccountService.Binding(fixture.User);

        var equivalent = fixture.User.TokenInvalidBefore!.Value.ToOffset(TimeSpan.FromHours(-5));
        SetTokenEpoch(fixture.User, equivalent);

        Assert.Equal(TimeSpan.FromHours(-5), fixture.User.TokenInvalidBefore!.Value.Offset);
        Assert.Equal(utcBinding, EmailAccountService.Binding(fixture.User));
    }

    [Fact]
    public void Binding_gives_a_null_token_epoch_its_own_representation()
    {
        var fixture = new Fixture();

        Assert.Null(fixture.User.TokenInvalidBefore);
        var withoutEpoch = EmailAccountService.Binding(fixture.User);

        fixture.User.InvalidateTokens(new DateTimeOffset(2026, 12, 9, 6, 30, 15, TimeSpan.Zero));

        Assert.NotEqual(withoutEpoch, EmailAccountService.Binding(fixture.User));
    }

    [Theory]
    [InlineData("en-US")]
    [InlineData("zh-CN")]
    [InlineData("ar-SA")]
    public void Binding_is_culture_independent(string cultureName)
    {
        var fixture = new Fixture();
        fixture.User.InvalidateTokens(new DateTimeOffset(2026, 12, 9, 6, 30, 15, TimeSpan.Zero));
        var expected = EmailAccountService.Binding(fixture.User);
        var originalCulture = CultureInfo.CurrentCulture;

        try
        {
            CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo(cultureName);
            Assert.Equal(expected, EmailAccountService.Binding(fixture.User));
        }
        finally
        {
            CultureInfo.CurrentCulture = originalCulture;
        }
    }

    [PostgreSqlTheory]
    [Trait("Category", "PostgreSql")]
    [InlineData(true)]
    public async Task Binding_survives_postgresql_microsecond_round_trip(bool _)
    {
        await using var context = CreatePostgreSqlContext();
        await using var transaction = await context.Database.BeginTransactionAsync();
        var user = User.Create(
            $"binding-{Guid.NewGuid():N}",
            "Test-password-only-123!",
            "Binding precision",
            "binding@example.test");
        context.Add(user);
        await context.SaveChangesAsync();

        var now = new DateTimeOffset(2026, 12, 9, 14, 30, 15, TimeSpan.FromHours(8))
            .AddTicks(1_234_569);
        user.InvalidateTokens(now);
        var expectedTicks = now.UtcTicks - now.UtcTicks % TimeSpan.TicksPerMicrosecond;
        Assert.Equal(expectedTicks, user.TokenInvalidBefore!.Value.UtcTicks);
        var expectedBinding = EmailAccountService.Binding(user);
        await context.SaveChangesAsync();
        context.ChangeTracker.Clear();

        var stored = await context.Users.SingleAsync(value => value.Id == user.Id);

        Assert.Equal(TimeSpan.Zero, stored.TokenInvalidBefore!.Value.Offset);
        Assert.Equal(expectedTicks, stored.TokenInvalidBefore.Value.UtcTicks);
        Assert.Equal(expectedBinding, EmailAccountService.Binding(stored));
    }

    [Fact]
    public async Task Login_code_is_consumed_once()
    {
        var fixture = new Fixture();
        await fixture.Service.SendPublicAsync("user@example.test", "login", default);
        var code = fixture.Sender.LastCode;

        Assert.Same(fixture.User, await fixture.Service.AuthenticateAsync(
            "user@example.test", code, default));
        Assert.Null(await fixture.Service.AuthenticateAsync(
            "user@example.test", code, default));
    }

    [Fact]
    public async Task Legacy_unversioned_code_is_invalid_and_a_new_code_can_be_requested()
    {
        var fixture = new Fixture();
        var legacyBinding = LegacyBinding(fixture.User);
        await fixture.Codes.SendAsync("user@example.test", "login", legacyBinding, default);
        var legacyCode = fixture.Sender.LastCode;

        Assert.NotEqual(legacyBinding, EmailAccountService.Binding(fixture.User));
        Assert.Null(await fixture.Service.AuthenticateAsync(
            "user@example.test", legacyCode, default));

        fixture.Clock.Advance(TimeSpan.FromSeconds(fixture.Codes.CooldownSeconds));
        await fixture.Service.SendPublicAsync("user@example.test", "login", default);
        var replacementCode = fixture.Sender.LastCode;

        Assert.Same(fixture.User, await fixture.Service.AuthenticateAsync(
            "user@example.test", replacementCode, default));
    }

    [Fact]
    public async Task Verification_send_requires_password_and_enabled_totp()
    {
        var fixture = new Fixture(totpEnabled: true, totpValid: false);

        await Assert.ThrowsAsync<InvalidOperationException>(() => fixture.Service.SendVerificationAsync(
            fixture.User.Id, "new@example.test", Fixture.CurrentPassword, "123456", default));
        Assert.Empty(fixture.Sender.Messages);

        fixture.TotpValid = true;
        await fixture.Service.SendVerificationAsync(
            fixture.User.Id, "new@example.test", Fixture.CurrentPassword, "123456", default);
        Assert.Single(fixture.Sender.Messages);

        await Assert.ThrowsAsync<InvalidOperationException>(() => fixture.Service.SendVerificationAsync(
            fixture.User.Id, "other@example.test", "wrong-password", "123456", default));
        Assert.Single(fixture.Sender.Messages);
    }

    [Fact]
    public async Task Verification_send_with_wrong_password_returns_friendly_error_without_sending()
    {
        var fixture = new Fixture(totpEnabled: false);

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            fixture.Service.SendVerificationAsync(
                fixture.User.Id, "new@example.test", "WrongPassword!42", null, default));

        Assert.Equal("当前密码无效或账号不可用。", exception.Message);
        Assert.Empty(fixture.Sender.Messages);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(null)]
    public async Task Verification_send_rejects_empty_current_password_without_sending(string? password)
    {
        var fixture = new Fixture();

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            fixture.Service.SendVerificationAsync(
                fixture.User.Id, "new@example.test", password!, null, default));

        Assert.Equal("请输入当前密码。", exception.Message);
        Assert.Empty(fixture.Sender.Messages);
    }

    [Fact]
    public async Task Accounts_without_email_or_disabled_accounts_do_not_receive_public_codes_or_authenticate()
    {
        foreach (var fixture in new[]
        {
            new Fixture(hasEmail: false),
            new Fixture(active: false),
            new Fixture(userExists: false),
            new Fixture(provisioned: true)
        })
        {
            await fixture.Service.SendPublicAsync("user@example.test", "login", default);
            await fixture.Service.SendPublicAsync("user@example.test", "reset-password", default);
            Assert.Empty(fixture.Sender.Messages);
            Assert.Null(await fixture.Service.AuthenticateAsync("user@example.test", "123456", default));
            await Assert.ThrowsAsync<InvalidOperationException>(() => fixture.Service.ResetPasswordAsync(
                "user@example.test", "123456", "NewPassword!42", null, default));
        }
    }

    [Fact]
    public async Task Login_code_cannot_reset_password_and_reset_code_cannot_authenticate()
    {
        var fixture = new Fixture();
        await fixture.Service.SendPublicAsync("user@example.test", "login", default);
        var loginCode = fixture.Sender.LastCode;

        await Assert.ThrowsAsync<InvalidOperationException>(() => fixture.Service.ResetPasswordAsync(
            "user@example.test", loginCode, "NewPassword!42", null, default));
        Assert.Same(fixture.User, await fixture.Service.AuthenticateAsync("user@example.test", loginCode, default));

        fixture.Clock.Advance(TimeSpan.FromSeconds(60));
        await fixture.Service.SendPublicAsync("user@example.test", "reset-password", default);
        var resetCode = fixture.Sender.LastCode;
        Assert.Null(await fixture.Service.AuthenticateAsync("user@example.test", resetCode, default));

        await fixture.Service.ResetPasswordAsync("user@example.test", resetCode, "NewPassword!42", null, default);
        Assert.True(fixture.User.VerifyPassword("NewPassword!42"));
        Assert.Equal(1, fixture.TokenRevocations);
        Assert.Equal(1, fixture.SessionRevocations);
    }

    [Fact]
    public async Task Email_binding_updates_address_and_revokes_tokens_and_sessions()
    {
        var fixture = new Fixture(hasEmail: false);
        await fixture.Service.SendVerificationAsync(
            fixture.User.Id, "new@example.test", Fixture.CurrentPassword, null, default);
        var code = fixture.Sender.LastCode;

        await fixture.Service.VerifyEmailAsync(fixture.User.Id, "new@example.test", code, default);

        Assert.Equal("new@example.test", fixture.User.Email);
        Assert.Equal(1, fixture.UserUpdates);
        Assert.Equal(1, fixture.TokenRevocations);
        Assert.Equal(1, fixture.SessionRevocations);
    }

    [Fact]
    public async Task Email_unbinding_with_current_password_clears_address_and_revokes_tokens_and_sessions()
    {
        var fixture = new Fixture();

        await fixture.Service.UnbindEmailAsync(fixture.User.Id, Fixture.CurrentPassword, null, default);

        Assert.Null(fixture.User.Email);
        Assert.Equal(1, fixture.UserUpdates);
        Assert.Equal(1, fixture.TokenRevocations);
        Assert.Equal(1, fixture.SessionRevocations);
    }

    [Theory]
    [InlineData("WrongPassword!42")]
    [InlineData("")]
    [InlineData("   ")]
    public async Task Email_unbinding_rejects_invalid_password_without_changing_email_or_revoking_credentials(string password)
    {
        var fixture = new Fixture();

        await Assert.ThrowsAsync<InvalidOperationException>(() => fixture.Service.UnbindEmailAsync(
            fixture.User.Id, password, null, default));

        Assert.Equal("user@example.test", fixture.User.Email);
        Assert.Equal(0, fixture.UserUpdates);
        Assert.Equal(0, fixture.TokenRevocations);
        Assert.Equal(0, fixture.SessionRevocations);
    }

    [Fact]
    public async Task Email_unbinding_requires_totp_when_enabled()
    {
        var fixture = new Fixture(totpEnabled: true, totpValid: false);

        await Assert.ThrowsAsync<InvalidOperationException>(() => fixture.Service.UnbindEmailAsync(
            fixture.User.Id, Fixture.CurrentPassword, "000000", default));
        Assert.Equal("user@example.test", fixture.User.Email);
        Assert.Equal(0, fixture.UserUpdates);
        Assert.Equal(0, fixture.TokenRevocations);
        Assert.Equal(0, fixture.SessionRevocations);

        fixture.TotpValid = true;
        await fixture.Service.UnbindEmailAsync(fixture.User.Id, Fixture.CurrentPassword, "123456", default);

        Assert.Null(fixture.User.Email);
        Assert.Equal(1, fixture.UserUpdates);
        Assert.Equal(1, fixture.TokenRevocations);
        Assert.Equal(1, fixture.SessionRevocations);
    }

    [Fact]
    public async Task Email_unbinding_rejects_accounts_without_a_bound_email()
    {
        var fixture = new Fixture(hasEmail: false);

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(() => fixture.Service.UnbindEmailAsync(
            fixture.User.Id, Fixture.CurrentPassword, null, default));

        Assert.Equal("当前账号尚未绑定邮箱。", exception.Message);
        Assert.Null(fixture.User.Email);
        Assert.Equal(0, fixture.UserUpdates);
        Assert.Equal(0, fixture.TokenRevocations);
        Assert.Equal(0, fixture.SessionRevocations);
    }

    [Fact]
    public async Task Changing_password_invalidates_binding_for_an_outstanding_verification_code()
    {
        var fixture = new Fixture(hasEmail: false);
        await fixture.Service.SendVerificationAsync(
            fixture.User.Id, "new@example.test", Fixture.CurrentPassword, null, default);
        var code = fixture.Sender.LastCode;
        fixture.User.ChangePassword("ChangedPassword!73");

        await Assert.ThrowsAsync<InvalidOperationException>(() => fixture.Service.VerifyEmailAsync(
            fixture.User.Id, "new@example.test", code, default));
        Assert.Null(fixture.User.Email);
        Assert.Equal(0, fixture.UserUpdates);
        Assert.Equal(0, fixture.TokenRevocations);
        Assert.Equal(0, fixture.SessionRevocations);
    }

    [Fact]
    public async Task Reset_requires_totp_and_does_not_consume_email_code_until_totp_succeeds()
    {
        var fixture = new Fixture(totpEnabled: true, totpValid: false);
        await fixture.Service.SendPublicAsync("user@example.test", "reset-password", default);
        var code = fixture.Sender.LastCode;

        await Assert.ThrowsAsync<InvalidOperationException>(() => fixture.Service.ResetPasswordAsync(
            "user@example.test", code, "NewPassword!42", "000000", default));
        Assert.False(fixture.User.VerifyPassword("NewPassword!42"));
        Assert.Equal(0, fixture.TokenRevocations);

        fixture.TotpValid = true;
        await fixture.Service.ResetPasswordAsync("user@example.test", code, "NewPassword!42", "123456", default);
        Assert.True(fixture.User.VerifyPassword("NewPassword!42"));
        Assert.Equal(1, fixture.TokenRevocations);
        Assert.Equal(1, fixture.SessionRevocations);
    }

    [Fact]
    public async Task Public_send_is_generic_for_unknown_accounts()
    {
        var fixture = new Fixture(userExists: false);

        await fixture.Service.SendPublicAsync("unknown@example.test", "login", default);

        Assert.Empty(fixture.Sender.Messages);
    }

    [Fact]
    public void User_ef_model_does_not_map_email_verification_state()
    {
        var options = new DbContextOptionsBuilder<NexusAuth.Persistence.DbContext>()
            .UseNpgsql("Host=localhost;Database=metadata-only;Username=test;Password=test")
            .Options;
        using var context = new NexusAuth.Persistence.DbContext(options);

        var user = context.Model.FindEntityType(typeof(User));
        Assert.NotNull(user);
        Assert.Null(user!.FindProperty("EmailVerifiedAt"));
        var usersTable = StoreObjectIdentifier.Table("users", "nexusauth");
        Assert.DoesNotContain(user.GetProperties().Select(property => property.GetColumnName(usersTable)),
            column => column == "email_verified_at");
    }

    [PostgreSqlTheory]
    [InlineData(true)]
    public async Task Legacy_mailboxes_require_review_and_rebinding_before_login_or_reset(bool _)
    {
        await using var db = CreatePostgreSqlContext();
        await using var transaction = await db.Database.BeginTransactionAsync();
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (root is not null && !Directory.Exists(Path.Combine(root.FullName, "database", "operations")))
            root = root.Parent;
        var operations = Path.Combine(root!.FullName, "database", "operations");
        var inventory = await File.ReadAllTextAsync(Path.Combine(operations, "legacy_email_inventory.sql"));
        var detach = await File.ReadAllTextAsync(Path.Combine(operations, "legacy_email_detach.sql"));
        User Account(bool mailbox = true)
        {
            var name = $"legacy-{Guid.NewGuid():N}";
            return User.Create(name, Fixture.CurrentPassword, "Test", mailbox ? $"{name}@example.test" : null);
        }

        var old = Account();
        var unknown = Account();
        var verified = Account();
        var empty = Account(false);
        var addresses = new[] { old.Email!, unknown.Email! };
        db.AddRange(old, unknown, verified, empty);
        await db.SaveChangesAsync();
        await db.Database.ExecuteSqlRawAsync(
            "SELECT set_config('nexusauth.email_cutoff', clock_timestamp()::text, true)");
        await db.Database.ExecuteSqlRawAsync(inventory);
        await db.Database.ExecuteSqlInterpolatedAsync($"""
            UPDATE legacy_email_review SET source = 'self_registration'
                WHERE user_id IN ({old.Id}, {verified.Id});
            UPDATE legacy_email_review SET ownership_verified = true WHERE user_id = {verified.Id};
            UPDATE legacy_email_review SET approved_for_detach = true WHERE user_id IN ({old.Id}, {unknown.Id});
            """);
        await db.Entry(old).ReloadAsync();
        Assert.Equal(addresses[0], old.Email);
        var recent = Account();
        var recentAddress = recent.Email;
        db.Add(recent);
        await db.SaveChangesAsync();
        await db.Database.ExecuteSqlRawAsync(detach);
        for (var i = 0; i < addresses.Length; i++)
        {
            var address = addresses[i];
            var user = i == 0 ? old : unknown;
            await db.Entry(user).ReloadAsync();
            Assert.Null(user.Email);
            Assert.NotNull(user.TokenInvalidBefore);
            var fixture = new Fixture(account: user);
            await fixture.Service.SendPublicAsync(address, "login", default);
            await fixture.Service.SendPublicAsync(address, "reset-password", default);
            Assert.Empty(fixture.Sender.Messages);
            Assert.Null(await fixture.Service.AuthenticateAsync(address, "wrong", default));
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                fixture.Service.ResetPasswordAsync(address, "wrong", "ChangedPassword!73", null, default));
            await fixture.Service.SendVerificationAsync(user.Id, address, Fixture.CurrentPassword, null, default);
            await fixture.Service.VerifyEmailAsync(user.Id, address, fixture.Sender.LastCode, default);
            await db.SaveChangesAsync();
            await db.Database.ExecuteSqlRawAsync(detach);
            await db.Entry(user).ReloadAsync();
            Assert.Equal(address, user.Email);
            fixture.Clock.Advance(TimeSpan.FromMinutes(1));
            await fixture.Service.SendPublicAsync(address, "login", default);
            Assert.Same(user, await fixture.Service.AuthenticateAsync(address, fixture.Sender.LastCode, default));
            fixture.Clock.Advance(TimeSpan.FromMinutes(1));
            await fixture.Service.SendPublicAsync(address, "reset-password", default);
            await fixture.Service.ResetPasswordAsync(address, fixture.Sender.LastCode, "ChangedPassword!73", null, default);
            Assert.False(user.VerifyPassword(Fixture.CurrentPassword));
        }
        var verifiedAddress = verified.Email;
        foreach (var account in new[] { empty, verified, recent })
            await db.Entry(account).ReloadAsync();
        Assert.Null(empty.Email);
        Assert.Equal(verifiedAddress, verified.Email);
        Assert.Equal(recentAddress, recent.Email);
        var trusted = new Fixture(account: verified);
        await trusted.Service.SendPublicAsync(verified.Email!, "login", default);
        Assert.Same(verified, await trusted.Service.AuthenticateAsync(verified.Email!, trusted.Sender.LastCode, default));
    }

    private sealed class Fixture
    {
        public const string CurrentPassword = "CurrentPassword!42";
        private readonly IServiceProvider provider;
        private readonly IUserRepository users;
        private readonly IUserService userService;
        private readonly ISecurityPolicyService policy;
        private readonly ITotpService totp;
        private readonly ITokenService tokens;
        private readonly ISsoSessionService sessions;
        private readonly bool userExists;

        public Fixture(bool hasEmail = true, bool active = true, bool totpEnabled = false, bool totpValid = true, bool userExists = true, bool provisioned = false, User? account = null)
        {
            this.userExists = userExists;
            User = account ?? User.Create("alice", CurrentPassword, "Alice", hasEmail ? "user@example.test" : null,
                provisionedByCredentialId: provisioned ? Guid.NewGuid() : null);
            if (!active) User.UpdateScimProfile("alice", "Alice", false, email: User.Email);
            TotpValid = totpValid;

            users = Proxy<IUserRepository>.Create((method, args) => method.Name switch
            {
                nameof(IUserRepository.FindByIdAsync) => args![0] is Guid id && id == User.Id ? User : null,
                nameof(IUserRepository.FindByEmailAsync) => userExists &&
                    string.Equals(args![0]?.ToString(), User.Email, StringComparison.OrdinalIgnoreCase) ? User : null,
                nameof(IUserRepository.UpdateAsync) => UpdateUser(),
                _ => null
            });
            userService = Proxy<IUserService>.Create((method, args) => method.Name switch
            {
                nameof(IUserService.ValidateCredentialsAsync) =>
                    args![1]?.ToString() == CurrentPassword ? User : null,
                _ => null
            });
            policy = Proxy<ISecurityPolicyService>.Create((method, _) =>
                method.Name == nameof(ISecurityPolicyService.CheckUser)
                    ? User.IsActive ? PolicyCheckResult.Success() : PolicyCheckResult.Failure("inactive")
                    : null);
            totp = Proxy<ITotpService>.Create((method, _) => method.Name switch
            {
                nameof(ITotpService.IsEnabledAsync) => totpEnabled,
                nameof(ITotpService.ValidateAsync) => TotpValid,
                _ => null
            });
            tokens = Proxy<ITokenService>.Create((method, _) =>
            {
                if (method.Name == nameof(ITokenService.RevokeAllUserTokensAsync)) TokenRevocations++;
                return null;
            });
            sessions = Proxy<ISsoSessionService>.Create((method, _) =>
            {
                if (method.Name == nameof(ISsoSessionService.RevokeAllForUserAsync)) SessionRevocations++;
                return null;
            });

            var store = new TestEmailVerificationCodeStore();
            var services = new ServiceCollection();
            services.AddSingleton<TimeProvider>(Clock);
            services.AddSingleton<IEmailSender>(Sender);
            services.AddSingleton<EmailSendRateLimiter>();
            services.AddScoped<IEmailVerificationCodeStore>(_ => store);
            provider = services.BuildServiceProvider();
            var codes = new EmailVerificationCodeService(
                provider.GetRequiredService<IServiceScopeFactory>(),
                Options.Create(new SmtpOptions { Enabled = true }),
                Clock);
            Codes = codes;
            Service = new EmailAccountService(
                users, userService, codes, policy, totp, tokens, sessions,
                NullLogger<EmailAccountService>.Instance);
        }

        public User User { get; }
        public RecordingSender Sender { get; } = new();
        public ManualTimeProvider Clock { get; } = new();
        public EmailVerificationCodeService Codes { get; }
        public EmailAccountService Service { get; }
        public bool TotpValid { get; set; }
        public int UserUpdates { get; private set; }
        public int TokenRevocations { get; set; }
        public int SessionRevocations { get; set; }

        private object? UpdateUser()
        {
            UserUpdates++;
            return null;
        }
    }

    private static NexusAuth.Persistence.DbContext CreatePostgreSqlContext()
    {
        var connectionString = Environment.GetEnvironmentVariable(PostgreSqlTimestampTests.ConnectionVariable)
            ?? throw new InvalidOperationException(
                $"Set {PostgreSqlTimestampTests.ConnectionVariable} to an isolated test database.");
        var settings = new NpgsqlConnectionStringBuilder(connectionString);
        if (settings.Host is not "localhost" and not "127.0.0.1"
            || settings.Database?.EndsWith("_utc_regression", StringComparison.Ordinal) != true)
            throw new InvalidOperationException(
                "Email binding regressions require a local database ending in _utc_regression.");
        return new NexusAuth.Persistence.DbContext(
            new DbContextOptionsBuilder<NexusAuth.Persistence.DbContext>()
                .UseNpgsql(connectionString)
                .Options);
    }

    private static void SetTokenEpoch(User user, DateTimeOffset? value) =>
        typeof(User).GetProperty(nameof(User.TokenInvalidBefore))!.SetValue(user, value);

    private static string LegacyBinding(User user) => user.Id + ":" + Convert.ToHexString(
        SHA256.HashData(Encoding.UTF8.GetBytes(
            user.PasswordHash + ":" + user.Email + ":" + user.TokenInvalidBefore?.ToUnixTimeSeconds())));

    private sealed class RecordingSender : IEmailSender
    {
        private static readonly Regex CodeRegex = new(@"\b(\d{6})\b", RegexOptions.Compiled);
        public List<(string To, string Subject, string Body)> Messages { get; } = [];
        public string LastCode => Regex.Match(Messages[^1].Body, CodeRegex.ToString()).Groups[1].Value;

        public Task SendAsync(string to, string subject, string textBody, CancellationToken ct = default)
        {
            Messages.Add((to, subject, textBody));
            return Task.CompletedTask;
        }
    }

    private sealed class ManualTimeProvider : TimeProvider
    {
        private DateTimeOffset now = new(2026, 10, 9, 0, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => now;
        public void Advance(TimeSpan amount) => now += amount;
    }

    public class Proxy<T> : DispatchProxy where T : class
    {
        private Func<MethodInfo, object?[]?, object?> handler = null!;

        public static T Create(Func<MethodInfo, object?[]?, object?> handler)
        {
            var instance = DispatchProxy.Create<T, Proxy<T>>();
            ((Proxy<T>)(object)instance).handler = handler;
            return instance;
        }

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
        {
            ArgumentNullException.ThrowIfNull(targetMethod);
            var result = handler(targetMethod, args);
            if (targetMethod.ReturnType == typeof(Task)) return Task.CompletedTask;
            if (targetMethod.ReturnType.IsGenericType && targetMethod.ReturnType.GetGenericTypeDefinition() == typeof(Task<>))
            {
                var resultType = targetMethod.ReturnType.GetGenericArguments()[0];
                return typeof(Task).GetMethod(nameof(Task.FromResult))!.MakeGenericMethod(resultType).Invoke(null, [result]);
            }
            return result;
        }
    }
}
