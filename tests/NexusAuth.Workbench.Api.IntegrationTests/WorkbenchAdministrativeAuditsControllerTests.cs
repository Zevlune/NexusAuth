using System.Globalization;
using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using NexusAuth.Application;
using NexusAuth.Workbench.Api.Audit;
using Xunit;

namespace NexusAuth.Workbench.Api.IntegrationTests;

public sealed class WorkbenchAdministrativeAuditsControllerTests
{
    [Fact]
    public async Task Endpoint_uses_default_management_authorization_and_caps_page_size()
    {
        var store = new RecordingAuditStore();
        using var configured = CreateConfiguredFixture(store);
        using var anonymous = configured.CreateAnonymousClient();
        using var ordinary = configured.CreateBearerClient(
            WorkbenchAdministrationAuthorizationFixture.OrdinaryUserId);
        using var administrator = configured.CreateBearerClient(
            WorkbenchAdministrationAuthorizationFixture.AdministratorId);

        Assert.Equal(
            HttpStatusCode.Unauthorized,
            (await anonymous.GetAsync("/api/administrative-audits")).StatusCode);
        Assert.Equal(
            HttpStatusCode.Forbidden,
            (await ordinary.GetAsync("/api/administrative-audits")).StatusCode);

        var actorId = Guid.Parse("dddddddd-dddd-dddd-dddd-dddddddddddd");
        var from = new DateTimeOffset(2042, 3, 14, 1, 0, 0, TimeSpan.Zero);
        var to = from.AddHours(1);
        var path = QueryHelpers.AddQueryString(
            "/api/administrative-audits",
            new Dictionary<string, string?>
            {
                ["auditAction"] = "Users.ResetPassword",
                ["actorId"] = actorId.ToString("D"),
                ["auditOutcome"] = "Succeeded",
                ["authentication"] = "Cookie",
                ["from"] = from.ToString("O", CultureInfo.InvariantCulture),
                ["to"] = to.ToString("O", CultureInfo.InvariantCulture),
                ["page"] = "0",
                ["pageSize"] = "501",
            });

        using var response = await administrator.GetAsync(path);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.True(body.RootElement.GetProperty("success").GetBoolean());
        var result = body.RootElement.GetProperty("result");
        Assert.Equal(1, result.GetProperty("page").GetInt32());
        Assert.Equal(100, result.GetProperty("pageSize").GetInt32());
        Assert.Equal(0, result.GetProperty("total").GetInt32());
        Assert.Equal(
            new WorkbenchAdministrativeAuditQuery(
                "Users.ResetPassword",
                actorId,
                "Succeeded",
                "Cookie",
                from,
                to),
            store.LastQuery);
        Assert.Equal(1, store.LastPage);
        Assert.Equal(100, store.LastPageSize);
    }

    [Fact]
    public async Task Invalid_time_range_returns_bad_request_before_querying_the_store()
    {
        var store = new RecordingAuditStore();
        using var configured = CreateConfiguredFixture(store);
        using var administrator = configured.CreateBearerClient(
            WorkbenchAdministrationAuthorizationFixture.AdministratorId);
        var path = QueryHelpers.AddQueryString(
            "/api/administrative-audits",
            new Dictionary<string, string?>
            {
                ["from"] = "2042-03-14T02:00:00Z",
                ["to"] = "2042-03-14T01:00:00Z",
            });

        using var response = await administrator.GetAsync(path);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Null(store.LastQuery);
    }

    private static WorkbenchAdministrationAuthorizationFixture CreateConfiguredFixture(
        RecordingAuditStore store) =>
        new(
            "nexusauth.workbench",
            services =>
            {
                services.RemoveAll<IWorkbenchAdministrativeAuditStore>();
                services.AddSingleton<IWorkbenchAdministrativeAuditStore>(store);
            });

    private sealed class RecordingAuditStore : IWorkbenchAdministrativeAuditStore
    {
        public WorkbenchAdministrativeAuditQuery? LastQuery { get; private set; }

        public int LastPage { get; private set; }

        public int LastPageSize { get; private set; }

        public Task AddAsync(
            WorkbenchAdministrativeAuditEvent auditEvent,
            CancellationToken ct = default) => Task.CompletedTask;

        public Task<PagedResult<WorkbenchAdministrativeAuditLogDto>> GetPagedAsync(
            WorkbenchAdministrativeAuditQuery query,
            int page,
            int pageSize,
            CancellationToken ct = default)
        {
            LastQuery = query;
            LastPage = page;
            LastPageSize = pageSize;
            return Task.FromResult(new PagedResult<WorkbenchAdministrativeAuditLogDto>(
                [],
                0,
                page,
                pageSize));
        }
    }
}
