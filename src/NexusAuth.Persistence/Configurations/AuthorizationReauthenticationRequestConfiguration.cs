using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using NexusAuth.Domain.Entities;

namespace NexusAuth.Persistence.Configurations;

public sealed class AuthorizationReauthenticationRequestConfiguration
    : IEntityTypeConfiguration<AuthorizationReauthenticationRequest>
{
    public void Configure(EntityTypeBuilder<AuthorizationReauthenticationRequest> builder)
    {
        builder.ToTable("authorization_reauthentication_requests", table =>
        {
            table.HasCheckConstraint(
                "ck_reauth_requests_request_id_hash",
                "request_id_hash ~ '^[A-Za-z0-9_-]{43}$'");
            table.HasCheckConstraint(
                "ck_reauth_requests_auth_request_hash",
                "authorization_request_hash ~ '^[A-Za-z0-9_-]{43}$'");
            table.HasCheckConstraint(
                "ck_reauth_requests_browser_binding_hash",
                "browser_binding_hash ~ '^[A-Za-z0-9_-]{43}$'");
            table.HasCheckConstraint(
                "ck_reauth_requests_expiry_after_creation",
                "expires_at > created_at");
            table.HasCheckConstraint(
                "ck_reauth_requests_binding",
                "(user_id IS NULL AND session_id IS NULL AND bound_at IS NULL) "
                + "OR (user_id IS NOT NULL AND session_id IS NOT NULL AND bound_at IS NOT NULL)");
            table.HasCheckConstraint(
                "ck_reauth_requests_consumption",
                "consumed_at IS NULL "
                + "OR (user_id IS NOT NULL AND session_id IS NOT NULL "
                + "AND bound_at IS NOT NULL AND consumed_at >= bound_at)");
        });

        builder.HasKey(request => request.Id);
        builder.Property(request => request.Id).HasColumnName("id");

        builder.Property(request => request.RequestIdHash)
            .HasColumnName("request_id_hash")
            .HasMaxLength(43)
            .IsRequired();
        builder.Property(request => request.BrowserBindingHash)
            .HasColumnName("browser_binding_hash")
            .HasMaxLength(43)
            .IsRequired();
        builder.Property(request => request.AuthorizationRequestHash)
            .HasColumnName("authorization_request_hash")
            .HasMaxLength(43)
            .IsRequired();
        builder.Property(request => request.AuthenticatedAfter)
            .HasColumnName("authenticated_after")
            .IsRequired();
        builder.Property(request => request.UserId).HasColumnName("user_id");
        builder.Property(request => request.SessionId).HasColumnName("session_id");
        builder.Property(request => request.CreatedAt)
            .HasColumnName("created_at")
            .IsRequired();
        builder.Property(request => request.ExpiresAt)
            .HasColumnName("expires_at")
            .IsRequired();
        builder.Property(request => request.BoundAt).HasColumnName("bound_at");
        builder.Property(request => request.ConsumedAt).HasColumnName("consumed_at");

        builder.HasIndex(request => request.RequestIdHash)
            .HasDatabaseName("ix_authorization_reauthentication_requests_request_id_hash")
            .IsUnique();
        builder.HasIndex(request => new
            {
                request.RequestIdHash,
                request.AuthorizationRequestHash,
                request.UserId,
                request.SessionId,
                request.ConsumedAt,
                request.ExpiresAt,
            })
            .HasDatabaseName("ix_authorization_reauthentication_requests_consume");
        builder.HasIndex(request => request.ExpiresAt)
            .HasDatabaseName("ix_authorization_reauthentication_requests_expires_at");
    }
}
