using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using NexusAuth.Application;
using NexusAuth.Workbench.Api.Audit;
using Xunit;

namespace NexusAuth.Workbench.Api.IntegrationTests;

public sealed class WorkbenchAdministrativeAuditSinkTests
{
    [Fact]
    public async Task Structured_log_is_written_even_when_persistence_fails()
    {
        var loggerFactory = new CapturingLoggerFactory();
        var store = new RecordingAuditStore(_ =>
            throw new InvalidOperationException("fictional-persistence-failure"));
        var sink = new WorkbenchLogAdministrativeAuditSink(loggerFactory, store);
        var auditEvent = CreateEvent();

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => sink.WriteAsync(auditEvent));

        var log = Assert.Single(loggerFactory.Entries);
        Assert.Equal(
            WorkbenchAdministrativeAuditMiddleware.LoggerCategory,
            log.Category);
        Assert.Equal(LogLevel.Information, log.Level);
        Assert.Equal(6100, log.EventId);
        Assert.Contains(auditEvent.AuditAction, log.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(
            "fictional-persistence-failure",
            log.Message,
            StringComparison.Ordinal);
    }

    [Fact]
    public async Task Structured_log_precedes_persistence_for_the_same_event()
    {
        var loggerFactory = new CapturingLoggerFactory();
        var persisted = new List<WorkbenchAdministrativeAuditEvent>();
        var store = new RecordingAuditStore(auditEvent =>
        {
            Assert.Single(loggerFactory.Entries);
            persisted.Add(auditEvent);
            return Task.CompletedTask;
        });
        var sink = new WorkbenchLogAdministrativeAuditSink(loggerFactory, store);
        var auditEvent = CreateEvent();

        await sink.WriteAsync(auditEvent);

        Assert.Equal(auditEvent, Assert.Single(persisted));
    }

    private static WorkbenchAdministrativeAuditEvent CreateEvent() => new(
        Guid.Parse("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"),
        new DateTimeOffset(2042, 3, 14, 1, 15, 9, TimeSpan.Zero),
        "Succeeded",
        "TestAdministrativeAudit.Write",
        "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
        "Bearer",
        "POST",
        StatusCodes.Status204NoContent,
        "cccccccc-cccc-cccc-cccc-cccccccccccc",
        "none",
        "api/test/{id:guid}",
        "trace-fictional-audit");

    private sealed class CapturingLoggerFactory : ILoggerFactory
    {
        private readonly CapturingLogger logger = new();

        public List<CapturedLog> Entries => logger.Entries;

        public void AddProvider(ILoggerProvider provider)
        {
        }

        public ILogger CreateLogger(string categoryName)
        {
            logger.Category = categoryName;
            return logger;
        }

        public void Dispose()
        {
        }
    }

    private sealed class CapturingLogger : ILogger
    {
        public string Category { get; set; } = string.Empty;

        public List<CapturedLog> Entries { get; } = [];

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            Entries.Add(new CapturedLog(
                Category,
                logLevel,
                eventId.Id,
                formatter(state, exception)));
        }
    }

    private sealed record CapturedLog(
        string Category,
        LogLevel Level,
        int EventId,
        string Message);

    private sealed class RecordingAuditStore(
        Func<WorkbenchAdministrativeAuditEvent, Task> add) : IWorkbenchAdministrativeAuditStore
    {
        public Task AddAsync(
            WorkbenchAdministrativeAuditEvent auditEvent,
            CancellationToken ct = default) => add(auditEvent);

        public Task<PagedResult<WorkbenchAdministrativeAuditLogDto>> GetPagedAsync(
            WorkbenchAdministrativeAuditQuery query,
            int page,
            int pageSize,
            CancellationToken ct = default) =>
            Task.FromResult(new PagedResult<WorkbenchAdministrativeAuditLogDto>(
                [],
                0,
                page,
                pageSize));
    }
}
