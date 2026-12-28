using System.Data;
using Npgsql;
using NpgsqlTypes;
using NexusAuth.Application;

namespace NexusAuth.Workbench.Api.Audit;

/// <summary>
/// Stores and queries redacted administrative audit events using short-lived,
/// independent PostgreSQL connections outside the business unit of work.
/// </summary>
public sealed class WorkbenchPostgreSqlAdministrativeAuditStore
    : IWorkbenchAdministrativeAuditStore
{
    private const string TableName = "nexusauth.administrative_audit_logs";

    private const string InsertSql = """
        INSERT INTO nexusauth.administrative_audit_logs
            (id, occurred_at, audit_outcome, audit_action, actor_id, authentication,
             http_method, status_code, target_id, credential_id, route, trace_id, changes)
        VALUES
            (@id, @occurred_at, @audit_outcome, @audit_action, @actor_id, @authentication,
             @http_method, @status_code, @target_id, @credential_id, @route, @trace_id, @changes);
        """;

    private readonly string connectionString;

    public WorkbenchPostgreSqlAdministrativeAuditStore(IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        connectionString = configuration.GetConnectionString("Default")
            ?? throw new InvalidOperationException(
                "ConnectionStrings:Default is required for administrative audit persistence.");
        if (string.IsNullOrWhiteSpace(connectionString))
        {
            throw new InvalidOperationException(
                "ConnectionStrings:Default is required for administrative audit persistence.");
        }
    }

    public async Task AddAsync(
        WorkbenchAdministrativeAuditEvent auditEvent,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(auditEvent);
        ct.ThrowIfCancellationRequested();

        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var command = new NpgsqlCommand(InsertSql, connection);
        command.Parameters.Add(new NpgsqlParameter("@id", NpgsqlDbType.Uuid)
        {
            Value = auditEvent.Id,
        });
        command.Parameters.Add(new NpgsqlParameter("@occurred_at", NpgsqlDbType.TimestampTz)
        {
            Value = auditEvent.OccurredAt.ToUniversalTime(),
        });
        command.Parameters.Add(Varchar("@audit_outcome", auditEvent.AuditOutcome, 16));
        command.Parameters.Add(Varchar("@audit_action", auditEvent.AuditAction, 128));
        command.Parameters.Add(NullableGuid("@actor_id", ParseGuid(auditEvent.ActorId)));
        command.Parameters.Add(Varchar("@authentication", auditEvent.Authentication, 16));
        command.Parameters.Add(Varchar("@http_method", auditEvent.HttpMethod, 8));
        command.Parameters.Add(new NpgsqlParameter("@status_code", NpgsqlDbType.Integer)
        {
            Value = auditEvent.StatusCode,
        });
        command.Parameters.Add(NullableGuid("@target_id", ParseGuid(auditEvent.TargetId)));
        command.Parameters.Add(NullableGuid("@credential_id", ParseGuid(auditEvent.CredentialId)));
        command.Parameters.Add(Varchar("@route", auditEvent.Route, 256));
        command.Parameters.Add(Varchar("@trace_id", auditEvent.TraceId, 128));
        command.Parameters.Add(Varchar("@changes", auditEvent.Changes, 2048));

        await command.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public async Task<PagedResult<WorkbenchAdministrativeAuditLogDto>> GetPagedAsync(
        WorkbenchAdministrativeAuditQuery query,
        int page,
        int pageSize,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(query);
        if (query.From is { } from && query.To is { } to && from > to)
            throw new ArgumentException("The audit time range is invalid.", nameof(query));

        var normalizedPage = Math.Max(1, page);
        var normalizedPageSize = pageSize <= 0 ? 10 : Math.Min(pageSize, 100);
        var (whereClause, filterParameters) = BuildFilters(query);
        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);

        var total = await CountAsync(
            connection,
            whereClause,
            filterParameters,
            ct).ConfigureAwait(false);
        var items = await ReadPageAsync(
            connection,
            whereClause,
            filterParameters,
            normalizedPage,
            normalizedPageSize,
            ct).ConfigureAwait(false);

        return new PagedResult<WorkbenchAdministrativeAuditLogDto>(
            items,
            total,
            normalizedPage,
            normalizedPageSize);
    }

    private async Task<NpgsqlConnection> OpenConnectionAsync(CancellationToken ct)
    {
        var connection = new NpgsqlConnection(connectionString);
        try
        {
            await connection.OpenAsync(ct).ConfigureAwait(false);
            return connection;
        }
        catch
        {
            await connection.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private static async Task<int> CountAsync(
        NpgsqlConnection connection,
        string whereClause,
        IReadOnlyList<NpgsqlParameter> filterParameters,
        CancellationToken ct)
    {
        await using var command = new NpgsqlCommand(
            $"SELECT count(*) FROM {TableName}{whereClause};",
            connection);
        AddFilterParameters(command, filterParameters);
        var value = await command.ExecuteScalarAsync(ct).ConfigureAwait(false);
        var count = value is null or DBNull ? 0L : Convert.ToInt64(value);
        return count >= int.MaxValue ? int.MaxValue : (int)count;
    }

    private static async Task<List<WorkbenchAdministrativeAuditLogDto>> ReadPageAsync(
        NpgsqlConnection connection,
        string whereClause,
        IReadOnlyList<NpgsqlParameter> filterParameters,
        int page,
        int pageSize,
        CancellationToken ct)
    {
        var offset = (long)(page - 1) * pageSize;
        var sql = $"""
            SELECT id, occurred_at, audit_outcome, audit_action, actor_id, authentication,
                   http_method, status_code, target_id, credential_id, route, trace_id, changes
            FROM {TableName}{whereClause}
            ORDER BY occurred_at DESC, id DESC
            LIMIT @limit OFFSET @offset;
            """;
        await using var command = new NpgsqlCommand(sql, connection);
        AddFilterParameters(command, filterParameters);
        command.Parameters.Add(new NpgsqlParameter("@limit", NpgsqlDbType.Integer)
        {
            Value = pageSize,
        });
        command.Parameters.Add(new NpgsqlParameter("@offset", NpgsqlDbType.Bigint)
        {
            Value = offset,
        });

        var items = new List<WorkbenchAdministrativeAuditLogDto>(pageSize);
        await using var reader = await command.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            items.Add(new WorkbenchAdministrativeAuditLogDto(
                reader.GetGuid(0),
                reader.GetFieldValue<DateTimeOffset>(1),
                reader.GetString(2),
                reader.GetString(3),
                reader.IsDBNull(4) ? null : reader.GetGuid(4),
                reader.GetString(5),
                reader.GetString(6),
                reader.GetInt32(7),
                reader.IsDBNull(8) ? null : reader.GetGuid(8),
                reader.IsDBNull(9) ? null : reader.GetGuid(9),
                reader.GetString(10),
                reader.GetString(11),
                reader.GetString(12)));
        }

        return items;
    }

    private static (string WhereClause, List<NpgsqlParameter> Parameters) BuildFilters(
        WorkbenchAdministrativeAuditQuery query)
    {
        var clauses = new List<string>();
        var parameters = new List<NpgsqlParameter>();
        if (!string.IsNullOrWhiteSpace(query.AuditAction))
        {
            clauses.Add("audit_action = @audit_action");
            parameters.Add(Varchar("@audit_action", query.AuditAction.Trim(), 128));
        }

        if (query.ActorId is { } actorId)
        {
            clauses.Add("actor_id = @actor_id");
            parameters.Add(NullableGuid("@actor_id", actorId));
        }

        if (!string.IsNullOrWhiteSpace(query.AuditOutcome))
        {
            clauses.Add("audit_outcome = @audit_outcome");
            parameters.Add(Varchar("@audit_outcome", query.AuditOutcome.Trim(), 16));
        }

        if (!string.IsNullOrWhiteSpace(query.Authentication))
        {
            clauses.Add("authentication = @authentication");
            parameters.Add(Varchar("@authentication", query.Authentication.Trim(), 16));
        }

        if (query.From is { } from)
        {
            clauses.Add("occurred_at >= @from");
            parameters.Add(new NpgsqlParameter("@from", NpgsqlDbType.TimestampTz)
            {
                Value = from.ToUniversalTime(),
            });
        }

        if (query.To is { } to)
        {
            clauses.Add("occurred_at <= @to");
            parameters.Add(new NpgsqlParameter("@to", NpgsqlDbType.TimestampTz)
            {
                Value = to.ToUniversalTime(),
            });
        }

        return clauses.Count == 0
            ? (string.Empty, parameters)
            : (" WHERE " + string.Join(" AND ", clauses), parameters);
    }

    private static void AddFilterParameters(
        NpgsqlCommand command,
        IReadOnlyList<NpgsqlParameter> parameters)
    {
        foreach (var parameter in parameters)
            command.Parameters.Add(CloneParameter(parameter));
    }

    private static NpgsqlParameter CloneParameter(NpgsqlParameter source) =>
        source.NpgsqlDbType switch
        {
            NpgsqlDbType.TimestampTz => new NpgsqlParameter(source.ParameterName, NpgsqlDbType.TimestampTz)
            {
                Value = source.Value,
            },
            _ => new NpgsqlParameter(source.ParameterName, source.NpgsqlDbType)
            {
                Value = source.Value,
                Size = source.Size,
            },
        };

    private static NpgsqlParameter Varchar(string name, string value, int size) =>
        new(name, NpgsqlDbType.Varchar, size)
        {
            Value = Clamp(value, size),
        };

    private static NpgsqlParameter NullableGuid(string name, Guid? value) =>
        new(name, NpgsqlDbType.Uuid)
        {
            Value = value is { } id ? id : DBNull.Value,
        };

    private static Guid? ParseGuid(string? value) =>
        Guid.TryParse(value, out var id) ? id : null;

    private static string Clamp(string? value, int maxLength)
    {
        var normalized = value ?? string.Empty;
        return normalized.Length <= maxLength
            ? normalized
            : normalized[..maxLength];
    }
}
