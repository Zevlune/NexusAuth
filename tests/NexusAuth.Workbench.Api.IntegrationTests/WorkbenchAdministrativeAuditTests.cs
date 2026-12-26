using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using NexusAuth.Workbench.Api.Audit;
using Xunit;

namespace NexusAuth.Workbench.Api.IntegrationTests;

public sealed class WorkbenchAdministrativeAuditTests(
    WorkbenchAdministrationAuthorizationFixture fixture)
    : IClassFixture<WorkbenchAdministrationAuthorizationFixture>
{
    [Fact]
    public async Task Cookie_write_emits_actor_action_target_and_status_without_secrets()
    {
        fixture.AuditLog.Clear();
        const string secret = "fictional-password-must-not-be-logged";
        using var client = await SignInAdministratorAsync("https://workbench.example.test");
        using var request = ResetPasswordRequest(
            "https://workbench.example.test",
            secret);

        using var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        var audit = Assert.Single(
            fixture.AuditLog.Snapshot(),
            item => item.AuditAction == "Users.ResetPassword");
        Assert.Equal("Succeeded", audit.AuditOutcome);
        Assert.Equal(
            WorkbenchAdministrationAuthorizationFixture.AdministratorId.ToString("D"),
            audit.ActorId);
        Assert.Equal("Cookie", audit.Authentication);
        Assert.Equal("POST", audit.HttpMethod);
        Assert.Equal(204, audit.StatusCode);
        Assert.Equal(
            WorkbenchAdministrationAuthorizationFixture.TargetUserId.ToString("D"),
            audit.TargetId);
        Assert.Equal("none", audit.CredentialId);
        Assert.DoesNotContain(
            secret,
            JsonSerializer.Serialize(audit),
            StringComparison.Ordinal);
    }

    [Fact]
    public async Task Rejected_cookie_write_is_audited_without_request_body()
    {
        fixture.AuditLog.Clear();
        const string secret = "fictional-body-not-for-audit";
        using var client = await SignInAdministratorAsync("https://workbench.example.test");
        using var request = ResetPasswordRequest(origin: null, secret);

        using var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        var audit = Assert.Single(
            fixture.AuditLog.Snapshot(),
            item => item.AuditAction == "Users.ResetPassword");
        Assert.Equal("Denied", audit.AuditOutcome);
        Assert.Equal(403, audit.StatusCode);
        Assert.DoesNotContain(
            secret,
            JsonSerializer.Serialize(audit),
            StringComparison.Ordinal);
    }

    [Fact]
    public async Task Read_requests_are_not_audited_and_bearer_writes_remain_supported()
    {
        fixture.AuditLog.Clear();
        using var client = fixture.CreateBearerClient(
            WorkbenchAdministrationAuthorizationFixture.AdministratorId);

        using var write = await client.PostAsync(
            $"/api/users/{WorkbenchAdministrationAuthorizationFixture.TargetUserId}/revoke-tokens",
            null);
        Assert.Equal(HttpStatusCode.NoContent, write.StatusCode);
        var writeCount = fixture.AuditLog.Snapshot().Count;

        using var read = await client.GetAsync("/api/users");
        Assert.Equal(HttpStatusCode.OK, read.StatusCode);
        Assert.Equal(writeCount, fixture.AuditLog.Snapshot().Count);

        var audit = Assert.Single(
            fixture.AuditLog.Snapshot(),
            item => item.AuditAction == "Users.RevokeTokens");
        Assert.Equal("Bearer", audit.Authentication);
    }

    [Theory]
    [InlineData("scim-credentials", "ScimCredentials.Revoke", "ScimServicePrincipalCredential.RevocationConfirmed")]
    [InlineData("open-api-credentials", "OpenApiCredentials.Revoke", "OpenApiCredential.RevocationConfirmed")]
    public async Task Credential_revoke_audits_confirmed_state_and_rejects_missing_credential(
        string route, string action, string expectedSummary)
    {
        fixture.AuditLog.Clear();
        using var client = fixture.CreateBearerClient(
            WorkbenchAdministrationAuthorizationFixture.AdministratorId);
        var credentialId = WorkbenchAdministrationAuthorizationFixture.TargetUserId;

        using var response = await client.PostAsync($"/api/{route}/{credentialId}/revoke", null);

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        var audit = Assert.Single(fixture.AuditLog.Snapshot(), item => item.AuditAction == action);
        Assert.Equal("Succeeded", audit.AuditOutcome);
        Assert.Equal(credentialId.ToString("D"), audit.TargetId);
        Assert.Equal(credentialId.ToString("D"), audit.CredentialId);
        Assert.Equal(expectedSummary, audit.Changes);
        Assert.DoesNotContain(client.DefaultRequestHeaders.Authorization!.Parameter!, JsonSerializer.Serialize(audit));

        fixture.AuditLog.Clear();
        using var repeated = await client.PostAsync($"/api/{route}/{credentialId}/revoke", null);
        Assert.Equal(HttpStatusCode.NoContent, repeated.StatusCode);
        Assert.Equal(expectedSummary, Assert.Single(fixture.AuditLog.Snapshot()).Changes);

        fixture.AuditLog.Clear();
        using var missing = await client.PostAsync($"/api/{route}/{Guid.NewGuid()}/revoke", null);

        Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);
        var missingAudit = Assert.Single(fixture.AuditLog.Snapshot(), item => item.AuditAction == action);
        Assert.Equal("Failed", missingAudit.AuditOutcome);
        Assert.Equal("none", missingAudit.CredentialId);
        Assert.Equal(string.Empty, missingAudit.Changes);

        fixture.AuditLog.Clear();
        using var unauthorizedClient = fixture.CreateBearerClient(
            WorkbenchAdministrationAuthorizationFixture.OrdinaryUserId);
        using var denied = await unauthorizedClient.PostAsync($"/api/{route}/{credentialId}/revoke", null);

        Assert.Equal(HttpStatusCode.Forbidden, denied.StatusCode);
        var deniedAudit = Assert.Single(fixture.AuditLog.Snapshot(), item => item.AuditAction == action);
        Assert.Equal("Denied", deniedAudit.AuditOutcome);
        Assert.Equal("none", deniedAudit.CredentialId);
        Assert.Equal(string.Empty, deniedAudit.Changes);
    }

    private async Task<HttpClient> SignInAdministratorAsync(string baseAddress)
    {
        var client = fixture.CreateAnonymousClient(baseAddress);
        using var signIn = await client.GetAsync(
            $"/__test/sign-in/{WorkbenchAdministrationAuthorizationFixture.AdministratorId}");
        Assert.Equal(HttpStatusCode.OK, signIn.StatusCode);
        return client;
    }

    private static HttpRequestMessage ResetPasswordRequest(
        string? origin,
        string password)
    {
        var request = new HttpRequestMessage(
            HttpMethod.Post,
            $"/api/users/{WorkbenchAdministrationAuthorizationFixture.TargetUserId}/reset-password")
        {
            Content = JsonContent.Create(new { newPassword = password }),
        };
        if (origin is not null)
            request.Headers.Add("Origin", origin);
        return request;
    }
}

internal sealed class RecordingWorkbenchAuditSink(
    WorkbenchAuditCollector collector) : IWorkbenchAdministrativeAuditSink
{
    public Task WriteAsync(
        WorkbenchAdministrativeAuditEvent auditEvent,
        CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        collector.Add(auditEvent);
        return Task.CompletedTask;
    }
}

internal sealed class WorkbenchAuditCollector
{
    private readonly ConcurrentQueue<WorkbenchAdministrativeAuditEvent> records = new();

    public void Add(WorkbenchAdministrativeAuditEvent record) => records.Enqueue(record);

    public void Clear() => records.Clear();

    public IReadOnlyList<WorkbenchAdministrativeAuditEvent> Snapshot() => records.ToArray();
}
