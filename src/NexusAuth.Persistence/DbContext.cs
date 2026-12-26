using Luck.EntityFrameworkCore.DbContexts;
using Microsoft.EntityFrameworkCore;
using NexusAuth.Domain.AggregateRoots.ApiResources;
using NexusAuth.Domain.AggregateRoots.OAuthClients;
using NexusAuth.Domain.AggregateRoots.Users;
using NexusAuth.Domain.Entities;
using NexusAuth.Persistence.Converters;

namespace NexusAuth.Persistence;

public class DbContext(DbContextOptions options) : LuckDbContextBase(options)
{
    internal event Action<Guid, string>? CredentialRevoked;

    internal void ReportRevocation<T>(Guid id, bool changed) =>
        CredentialRevoked?.Invoke(id, $"{typeof(T).Name}.RevokedAndInactive {!changed}->True");

    public DbSet<User> Users => Set<User>();

    public DbSet<UserCredential> UserCredentials => Set<UserCredential>();

    public DbSet<UserRecoveryCode> UserRecoveryCodes => Set<UserRecoveryCode>();

    public DbSet<SecondFactorRecoveryAudit> SecondFactorRecoveryAudits => Set<SecondFactorRecoveryAudit>();

    public DbSet<UserExternalIdentity> UserExternalIdentities => Set<UserExternalIdentity>();

    public DbSet<WebAuthnCredential> WebAuthnCredentials => Set<WebAuthnCredential>();

    public DbSet<WebAuthnChallenge> WebAuthnChallenges => Set<WebAuthnChallenge>();

    public DbSet<OAuthClient> OAuthClients => Set<OAuthClient>();

    public DbSet<OAuthClientSecret> OAuthClientSecrets => Set<OAuthClientSecret>();

    public DbSet<ApiResource> ApiResources => Set<ApiResource>();

    public DbSet<ClientApiResource> ClientApiResources => Set<ClientApiResource>();

    public DbSet<AuthorizationCode> AuthorizationCodes => Set<AuthorizationCode>();

    public DbSet<RefreshToken> RefreshTokens => Set<RefreshToken>();

    public DbSet<DeviceAuthorization> DeviceAuthorizations => Set<DeviceAuthorization>();

    public DbSet<TokenBlacklistEntry> TokenBlacklistEntries => Set<TokenBlacklistEntry>();

    public DbSet<SsoSession> SsoSessions => Set<SsoSession>();

    public DbSet<AuthorizationReauthenticationRequest> AuthorizationReauthenticationRequests =>
        Set<AuthorizationReauthenticationRequest>();

    public DbSet<LoginAuditLog> LoginAuditLogs => Set<LoginAuditLog>();

    public DbSet<ScimServicePrincipalCredential> ScimServicePrincipalCredentials =>
        Set<ScimServicePrincipalCredential>();

    public DbSet<OpenApiCredential> OpenApiCredentials => Set<OpenApiCredential>();

    protected override void ConfigureConventions(ModelConfigurationBuilder configurationBuilder)
    {
        base.ConfigureConventions(configurationBuilder);
        configurationBuilder.Properties<DateTimeOffset>()
            .HaveConversion<UtcDateTimeOffsetConverter>();
    }

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        modelBuilder.HasDefaultSchema("nexusauth");
        modelBuilder.ApplyConfigurationsFromAssembly(GetType().Assembly);
    }
}
