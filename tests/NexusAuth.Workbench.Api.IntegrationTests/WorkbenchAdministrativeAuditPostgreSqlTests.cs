using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.EntityFrameworkCore;
using NexusAuth.Domain.AggregateRoots.OAuthClients;
using NexusAuth.Domain.Entities;
using NexusAuth.Persistence;
using NexusAuth.Workbench.Api.Audit;
using Npgsql;
using Xunit;

namespace NexusAuth.Workbench.Api.IntegrationTests;

public sealed class WorkbenchAdministrativeAuditPostgreSqlTests
{
    internal const string ConnectionVariable = "NEXUSAUTH_TEST_POSTGRES_CONNECTION";

    [WorkbenchPostgreSqlFact]
    public async Task Table_contains_only_redacted_administrative_audit_columns()
    {
        await using var connection = new NpgsqlConnection(ConnectionString());
        await connection.OpenAsync();
        await using var command = new NpgsqlCommand(
            """
            SELECT column_name
            FROM information_schema.columns
            WHERE table_schema = 'nexusauth'
              AND table_name = 'administrative_audit_logs'
            ORDER BY ordinal_position;
            """,
            connection);
        var columns = new List<string>();
        await using var reader = await command.ExecuteReaderAsync();
        while (await reader.ReadAsync())
            columns.Add(reader.GetString(0));

        Assert.Equal(
            [
                "id",
                "occurred_at",
                "audit_outcome",
                "audit_action",
                "actor_id",
                "authentication",
                "http_method",
                "status_code",
                "target_id",
                "credential_id",
                "route",
                "trace_id",
                "changes",
            ],
            columns);
        Assert.DoesNotContain(columns, column =>
            column.Contains("body", StringComparison.OrdinalIgnoreCase)
            || column.Contains("secret", StringComparison.OrdinalIgnoreCase)
            || column.Contains("token", StringComparison.OrdinalIgnoreCase)
            || column.Contains("password", StringComparison.OrdinalIgnoreCase)
            || column.Contains("header", StringComparison.OrdinalIgnoreCase)
            || column.Contains("query", StringComparison.OrdinalIgnoreCase));
    }

    [WorkbenchPostgreSqlFact]
    public async Task Store_persists_redacted_event_and_queries_it_with_filters()
    {
        var store = CreateStore();
        var now = TruncateToMicroseconds(DateTimeOffset.UtcNow);
        var auditEvent = CreateEvent(
            Guid.NewGuid(),
            Guid.NewGuid(),
            now,
            "Workbench.Tests.Persistence." + Guid.NewGuid().ToString("N"),
            "Succeeded",
            StatusCodes.Status204NoContent) with { Changes = "OAuthClient.RedirectUris +1 -0" };

        try
        {
            await store.AddAsync(auditEvent);
            var result = await store.GetPagedAsync(
                new WorkbenchAdministrativeAuditQuery(
                    auditEvent.AuditAction,
                    Guid.Parse(auditEvent.ActorId),
                    auditEvent.AuditOutcome,
                    auditEvent.Authentication,
                    auditEvent.OccurredAt.AddMinutes(-1),
                    auditEvent.OccurredAt.AddMinutes(1)),
                page: 1,
                pageSize: 10);

            Assert.Equal(1, result.Total);
            var item = Assert.Single(result.Items);
            Assert.Equal(auditEvent.Id, item.Id);
            Assert.Equal(auditEvent.AuditAction, item.AuditAction);
            Assert.Equal(auditEvent.AuditOutcome, item.AuditOutcome);
            Assert.Equal(Guid.Parse(auditEvent.ActorId), item.ActorId);
            Assert.Equal(auditEvent.Authentication, item.Authentication);
            Assert.Equal(auditEvent.HttpMethod, item.HttpMethod);
            Assert.Equal(auditEvent.StatusCode, item.StatusCode);
            Assert.Equal(Guid.Parse(auditEvent.TargetId), item.TargetId);
            Assert.Null(item.CredentialId);
            Assert.Equal(auditEvent.Route, item.Route);
            Assert.Equal(auditEvent.TraceId, item.TraceId);
            Assert.Equal(auditEvent.Changes, item.Changes);
            Assert.True(
                (item.OccurredAt - auditEvent.OccurredAt).Duration()
                <= TimeSpan.FromMicroseconds(1));
        }
        finally
        {
            await DeleteRowsAsync(auditEvent.Id);
        }
    }

    [WorkbenchPostgreSqlFact]
    public async Task Query_orders_newest_first_and_applies_filters_and_page_size_cap()
    {
        var store = CreateStore();
        var baseTime = TruncateToMicroseconds(DateTimeOffset.UtcNow.AddMinutes(-5));
        var action = "Workbench.Tests.Paging." + Guid.NewGuid().ToString("N");
        var actor = Guid.NewGuid();
        var otherActor = Guid.NewGuid();
        var events = new[]
        {
            CreateEvent(Guid.NewGuid(), actor, baseTime, action, "Succeeded", 204),
            CreateEvent(Guid.NewGuid(), otherActor, baseTime.AddSeconds(10), action, "Succeeded", 204),
            CreateEvent(Guid.NewGuid(), actor, baseTime.AddSeconds(20), action, "Denied", 403),
            CreateEvent(Guid.NewGuid(), actor, baseTime.AddSeconds(30), action, "Succeeded", 204),
        };

        try
        {
            foreach (var auditEvent in events)
                await store.AddAsync(auditEvent);

            var firstPage = await store.GetPagedAsync(
                new WorkbenchAdministrativeAuditQuery(action, actor),
                page: 1,
                pageSize: 2);
            Assert.Equal(3, firstPage.Total);
            Assert.Equal(2, firstPage.Items.Count);
            Assert.Equal(events[3].Id, firstPage.Items[0].Id);
            Assert.Equal(events[2].Id, firstPage.Items[1].Id);

            var secondPage = await store.GetPagedAsync(
                new WorkbenchAdministrativeAuditQuery(action, actor),
                page: 2,
                pageSize: 2);
            Assert.Equal(3, secondPage.Total);
            Assert.Equal(events[0].Id, Assert.Single(secondPage.Items).Id);

            var denied = await store.GetPagedAsync(
                new WorkbenchAdministrativeAuditQuery(
                    action,
                    actor,
                    AuditOutcome: "Denied"),
                page: 1,
                pageSize: 10);
            Assert.Equal(events[2].Id, Assert.Single(denied.Items).Id);

            var ranged = await store.GetPagedAsync(
                new WorkbenchAdministrativeAuditQuery(
                    action,
                    actor,
                    From: baseTime.AddSeconds(20),
                    To: baseTime.AddSeconds(30)),
                page: 1,
                pageSize: 10);
            Assert.Equal(2, ranged.Total);
            Assert.Equal(
                [events[3].Id, events[2].Id],
                ranged.Items.Select(item => item.Id).ToArray());

            var capped = await store.GetPagedAsync(
                new WorkbenchAdministrativeAuditQuery(action),
                page: 1,
                pageSize: 1_000);
            Assert.Equal(100, capped.PageSize);
        }
        finally
        {
            await DeleteRowsAsync(events.Select(auditEvent => auditEvent.Id).ToArray());
        }
    }

    [WorkbenchPostgreSqlFact]
    public async Task Creation_and_update_capture_server_ids_and_redacted_differences_only()
    {
        await using var db = new Persistence.DbContext(new DbContextOptionsBuilder<Persistence.DbContext>()
            .UseNpgsql(ConnectionString()).Options);
        await using var transaction = await db.Database.BeginTransactionAsync();
        var created = ScimServicePrincipalCredential.Create($"audit-{Guid.NewGuid():N}");
        using (var changes = new AdministrativeChanges(db))
        {
            db.Add(created.Entity);
            await db.SaveChangesAsync();
            Assert.Equal(created.Entity.Id, changes.CredentialId);
            Assert.Equal(created.Entity.Id, changes.TargetId);
            Assert.Equal("ScimServicePrincipalCredential.Added", changes.Summary);
        }

        var client = OAuthClient.Create($"audit-{Guid.NewGuid():N}", "Test");
        db.Add(client);
        await db.SaveChangesAsync();
        using var update = new AdministrativeChanges(db);
        client.Update(redirectUris: ["https://fictional.example.test/callback"], isActive: false);
        await db.SaveChangesAsync();
        Assert.Equal(client.Id, update.TargetId);
        Assert.Contains("OAuthClient.RedirectUris +1 -0", update.Summary);
        Assert.Contains("OAuthClient.IsActive True->False", update.Summary);
        Assert.DoesNotContain("fictional", update.Summary);
    }

    private static WorkbenchPostgreSqlAdministrativeAuditStore CreateStore()
    {
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["ConnectionStrings:Default"] = ConnectionString(),
            })
            .Build();
        return new WorkbenchPostgreSqlAdministrativeAuditStore(configuration);
    }

    private static WorkbenchAdministrativeAuditEvent CreateEvent(
        Guid id,
        Guid actorId,
        DateTimeOffset occurredAt,
        string action,
        string outcome,
        int statusCode) =>
        new(
            id,
            occurredAt,
            outcome,
            action,
            actorId.ToString("D"),
            "Cookie",
            "POST",
            statusCode,
            Guid.NewGuid().ToString("D"),
            "none",
            "api/test/{id:guid}",
            "trace-" + id.ToString("N"));

    private static DateTimeOffset TruncateToMicroseconds(DateTimeOffset value) =>
        new(value.Ticks - value.Ticks % TimeSpan.TicksPerMicrosecond, TimeSpan.Zero);

    private static async Task DeleteRowsAsync(params Guid[] ids)
    {
        await using var connection = new NpgsqlConnection(ConnectionString());
        await connection.OpenAsync();
        foreach (var id in ids)
        {
            await using var command = new NpgsqlCommand(
                "DELETE FROM nexusauth.administrative_audit_logs WHERE id = @id;",
                connection);
            command.Parameters.AddWithValue("@id", id);
            await command.ExecuteNonQueryAsync();
        }
    }

    private static string ConnectionString() =>
        Environment.GetEnvironmentVariable(ConnectionVariable)
        ?? throw new InvalidOperationException(
            $"{ConnectionVariable} must contain the isolated PostgreSQL test database connection.");
}

public sealed class WorkbenchPostgreSqlFactAttribute : FactAttribute
{
    public WorkbenchPostgreSqlFactAttribute()
    {
        if (string.IsNullOrWhiteSpace(
                Environment.GetEnvironmentVariable(
                    WorkbenchAdministrativeAuditPostgreSqlTests.ConnectionVariable)))
        {
            Skip =
                $"Set {WorkbenchAdministrativeAuditPostgreSqlTests.ConnectionVariable} "
                + "to run isolated administrative audit PostgreSQL regressions.";
        }
    }
}
