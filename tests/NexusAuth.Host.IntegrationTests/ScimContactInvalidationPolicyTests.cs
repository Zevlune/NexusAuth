using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using NexusAuth.Application.Services.Sessions;
using NexusAuth.Application.Users;
using NexusAuth.Domain.AggregateRoots.Users;
using NexusAuth.Domain.Entities;
using NexusAuth.Domain.Repositories;
using Xunit;

namespace NexusAuth.Host.IntegrationTests;

public sealed class ScimContactInvalidationPolicyTests
{
    [Theory]
    [InlineData("new@example.test", "13800000000", true)]
    [InlineData(" SAME@Example.Test ", " 13800000000 ", false)]
    [InlineData("same@example.test", "13900000000", true)]
    public void UpdateScimProfile_reports_only_actual_security_contact_changes(
        string email,
        string phoneNumber,
        bool expected)
    {
        var user = User.Create("contact", "password-for-fixture", "Contact", "same@example.test", "13800000000");

        var changed = user.UpdateScimProfile(
            user.Username,
            user.Nickname,
            user.IsActive,
            email: email,
            phoneNumber: phoneNumber);

        Assert.Equal(expected, changed);
    }

    [Fact]
    public async Task Administrator_contact_changes_invalidate_tokens_and_revoke_only_the_target_sessions()
    {
        var target = User.Create("target", "password-for-fixture", "Target", "old@example.test", "13800000000");
        var unrelated = User.Create("other", "password-for-fixture", "Other", "other@example.test", "13900000000");
        var fixture = new AdministratorFixture(target, unrelated);

        await fixture.Service.UpdateProfileAsync(
            target.Id,
            Request(email: "new@example.test", phoneNumber: target.PhoneNumber),
            CancellationToken.None);

        Assert.Equal("new@example.test", target.Email);
        Assert.NotNull(target.TokenInvalidBefore);
        Assert.Equal([("refresh", target.Id), ("session", target.Id)], fixture.Revocations);
        Assert.DoesNotContain(("refresh", unrelated.Id), fixture.Revocations);
        Assert.DoesNotContain(("session", unrelated.Id), fixture.Revocations);
    }

    [Fact]
    public async Task Administrator_phone_change_uses_the_same_invalidation_contract()
    {
        var target = User.Create("target", "password-for-fixture", "Target", "target@example.test", "13800000000");
        var fixture = new AdministratorFixture(target);

        await fixture.Service.UpdateProfileAsync(
            target.Id,
            Request(email: target.Email, phoneNumber: "13900000000"),
            CancellationToken.None);

        Assert.Equal("13900000000", target.PhoneNumber);
        Assert.NotNull(target.TokenInvalidBefore);
        Assert.Equal([("refresh", target.Id), ("session", target.Id)], fixture.Revocations);
    }

    [Fact]
    public async Task Administrator_profile_only_update_does_not_invalidate_tokens_or_sessions()
    {
        var target = User.Create("target", "password-for-fixture", "Target", "target@example.test", "13800000000");
        var fixture = new AdministratorFixture(target);

        var dto = await fixture.Service.UpdateProfileAsync(
            target.Id,
            Request(email: " TARGET@Example.Test ", phoneNumber: " 13800000000 ", title: "Engineer"),
            CancellationToken.None);

        Assert.Equal("Engineer", dto.Title);
        Assert.Null(target.TokenInvalidBefore);
        Assert.Empty(fixture.Revocations);
    }

    [Fact]
    public void Scim_concurrency_model_uses_xmin_and_per_credential_external_id_uniqueness()
    {
        var options = new DbContextOptionsBuilder<NexusAuth.Persistence.DbContext>()
            .UseNpgsql("Host=localhost;Database=metadata-only;Username=test;Password=test")
            .Options;
        using var context = new NexusAuth.Persistence.DbContext(options);

        var user = context.Model.FindEntityType(typeof(User));
        Assert.NotNull(user);
        var version = user!.FindProperty(nameof(User.Version));
        Assert.NotNull(version);
        Assert.Equal("xmin", version!.GetColumnName());
        Assert.True(version.IsConcurrencyToken);

        var owner = user.FindProperty(nameof(User.ProvisionedByCredentialId));
        Assert.NotNull(owner);
        Assert.Equal("provisioned_by_credential_id", owner!.GetColumnName());
        var foreignKey = Assert.Single(user.GetForeignKeys(), key => key.Properties.Contains(owner));
        Assert.Equal(typeof(ScimServicePrincipalCredential), foreignKey.PrincipalEntityType.ClrType);
        Assert.Equal(DeleteBehavior.SetNull, foreignKey.DeleteBehavior);

        var nonScimExternalId = Assert.Single(user.GetIndexes(),
            index => index.GetDatabaseName() == "ix_users_external_id");
        Assert.True(nonScimExternalId.IsUnique);
        Assert.Equal("external_id IS NOT NULL AND provisioned_by_credential_id IS NULL", nonScimExternalId.GetFilter());

        var scopedExternalId = Assert.Single(user.GetIndexes(),
            index => index.GetDatabaseName() == "ix_users_provisioned_by_credential_id_external_id");
        Assert.True(scopedExternalId.IsUnique);
        Assert.Equal(
            "provisioned_by_credential_id IS NOT NULL AND external_id IS NOT NULL",
            scopedExternalId.GetFilter());
        var ownership = Assert.Single(user.GetIndexes(),
            index => index.GetDatabaseName() == "ix_users_provisioned_by_credential_id");
        Assert.False(ownership.IsUnique);
        Assert.Equal("provisioned_by_credential_id IS NOT NULL", ownership.GetFilter());

        var credential = context.Model.FindEntityType(typeof(ScimServicePrincipalCredential));
        Assert.NotNull(credential);
        Assert.Contains(credential!.GetProperties(), property => property.IsConcurrencyToken);
    }

    private static UpdateManagedUserRequest Request(string? email, string? phoneNumber, string? title = null) =>
        new("Updated", email, phoneNumber, null, null, title, null, null, null, null);

    private sealed class AdministratorFixture
    {
        public AdministratorFixture(params User[] users)
        {
            var byId = users.ToDictionary(user => user.Id);
            var userRepository = HardeningProxy.Create<IUserRepository>((method, args) => method.Name switch
            {
                nameof(IUserRepository.FindByIdAsync) when args![0] is Guid id => byId.GetValueOrDefault(id),
                nameof(IUserRepository.FindByEmailAsync) => users.FirstOrDefault(user =>
                    string.Equals(user.Email, args![0]?.ToString(), StringComparison.OrdinalIgnoreCase)),
                nameof(IUserRepository.FindByPhoneNumberAsync) => users.FirstOrDefault(user =>
                    string.Equals(user.PhoneNumber, args![0]?.ToString(), StringComparison.Ordinal)),
                nameof(IUserRepository.UpdateAsync) => null,
                _ => null,
            });
            var refreshTokens = HardeningProxy.Create<IRefreshTokenRepository>((method, args) =>
            {
                if (method.Name == nameof(IRefreshTokenRepository.RevokeAllForUserAsync) && args![0] is Guid userId)
                    Revocations.Add(("refresh", userId));
                return null;
            });
            var sessions = HardeningProxy.Create<ISsoSessionService>((method, args) =>
            {
                if (method.Name == nameof(ISsoSessionService.RevokeAllForUserAsync) && args![0] is Guid userId)
                    Revocations.Add(("session", userId));
                return null;
            });
            Service = new UserManagementService(
                userRepository,
                refreshTokens,
                sessions,
                NullLogger<UserManagementService>.Instance);
        }

        public List<(string Source, Guid UserId)> Revocations { get; } = [];

        public UserManagementService Service { get; }
    }
}
