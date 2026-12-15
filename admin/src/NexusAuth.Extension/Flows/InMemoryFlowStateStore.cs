using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Options;

namespace NexusAuth.Extension;

/// <summary>Bounded, expiring process-local login state shared across request scopes.</summary>
public sealed class InMemoryFlowStateStore : IFlowStateStore, IDisposable
{
    private readonly Dictionary<string, InMemoryFlowStateStoreEntry> entries = new(StringComparer.Ordinal);
    private readonly SortedDictionary<DateTimeOffset, HashSet<string>> expiryIndex = new();
    private readonly Dictionary<string, int> sourceCounts = new(StringComparer.Ordinal);
    private readonly object gate = new();
    private readonly TimeProvider clock;
    private readonly TimeSpan lifetime;
    private readonly int capacity;
    private readonly int perSourceCapacity;
    private readonly ITimer cleanupTimer;

    /// <summary>Creates a bounded store whose timer is owned by the DI container.</summary>
    public InMemoryFlowStateStore(
        IOptions<OpenIdConnectFlowStateOptions> options,
        TimeProvider timeProvider)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(timeProvider);

        var settings = options.Value;
        if (settings.Capacity is < 1 or > 100_000
            || settings.PerSourceCapacity is < 1 or > 100_000
            || settings.Lifetime <= TimeSpan.Zero
            || settings.Lifetime > TimeSpan.FromHours(1))
        {
            throw new ArgumentOutOfRangeException(
                nameof(options),
                "Login state capacity or lifetime is invalid.");
        }

        clock = timeProvider;
        lifetime = settings.Lifetime;
        capacity = settings.Capacity;
        perSourceCapacity = settings.PerSourceCapacity;
        cleanupTimer = clock.CreateTimer(
            _ => Cleanup(),
            null,
            TimeSpan.FromMinutes(1),
            TimeSpan.FromMinutes(1));
    }

    /// <inheritdoc />
    public Task AddAsync(string state, FlowState flowState, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        ArgumentException.ThrowIfNullOrEmpty(state);
        ArgumentNullException.ThrowIfNull(flowState);
        ArgumentException.ThrowIfNullOrEmpty(flowState.BrowserBinding);

        lock (gate)
        {
            var now = clock.GetUtcNow();
            CleanupExpired(now);
            if (entries.Count >= capacity)
                throw new FlowStateCapacityExceededException();
            if (!string.IsNullOrEmpty(flowState.SourceKey)
                && sourceCounts.GetValueOrDefault(flowState.SourceKey) >= perSourceCapacity)
            {
                throw new FlowStateCapacityExceededException();
            }

            var expiresAt = now + lifetime;
            if (!entries.TryAdd(state, new InMemoryFlowStateStoreEntry(flowState, expiresAt)))
                throw new InvalidOperationException("Login state already exists.");

            AddToExpiryIndex(expiresAt, state);
            IncrementSource(flowState.SourceKey);
        }

        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task<FlowState?> TryTakeAsync(
        string state,
        string browserBinding,
        CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        ArgumentException.ThrowIfNullOrEmpty(state);
        ArgumentException.ThrowIfNullOrEmpty(browserBinding);

        lock (gate)
        {
            if (!entries.TryGetValue(state, out var entry))
                return Task.FromResult<FlowState?>(null);

            if (entry.ExpiresAt <= clock.GetUtcNow())
            {
                RemoveEntry(state, entry);
                return Task.FromResult<FlowState?>(null);
            }

            if (!FixedTimeEquals(entry.State.BrowserBinding, browserBinding))
                return Task.FromResult<FlowState?>(null);

            RemoveEntry(state, entry);
            return Task.FromResult<FlowState?>(entry.State);
        }
    }

    /// <inheritdoc />
    public Task RemoveAsync(string state, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        ArgumentException.ThrowIfNullOrEmpty(state);

        lock (gate)
        {
            if (entries.TryGetValue(state, out var entry))
                RemoveEntry(state, entry);
        }

        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public void Dispose() => cleanupTimer.Dispose();

    private void Cleanup()
    {
        lock (gate)
            CleanupExpired(clock.GetUtcNow());
    }

    private void CleanupExpired(DateTimeOffset now)
    {
        while (TryGetFirstExpiry(out var expiresAt, out var states))
        {
            if (expiresAt > now)
                return;

            expiryIndex.Remove(expiresAt);
            foreach (var state in states)
            {
                if (entries.Remove(state, out var entry))
                    DecrementSource(entry.State.SourceKey);
            }
        }
    }

    private void AddToExpiryIndex(DateTimeOffset expiresAt, string state)
    {
        if (!expiryIndex.TryGetValue(expiresAt, out var states))
        {
            states = new HashSet<string>(StringComparer.Ordinal);
            expiryIndex.Add(expiresAt, states);
        }

        states.Add(state);
    }

    private void RemoveEntry(string state, InMemoryFlowStateStoreEntry entry)
    {
        entries.Remove(state);
        DecrementSource(entry.State.SourceKey);
        if (!expiryIndex.TryGetValue(entry.ExpiresAt, out var states))
            return;

        states.Remove(state);
        if (states.Count == 0)
            expiryIndex.Remove(entry.ExpiresAt);
    }

    private void IncrementSource(string? sourceKey)
    {
        if (string.IsNullOrEmpty(sourceKey))
            return;

        sourceCounts[sourceKey] = sourceCounts.GetValueOrDefault(sourceKey) + 1;
    }

    private void DecrementSource(string? sourceKey)
    {
        if (string.IsNullOrEmpty(sourceKey)
            || !sourceCounts.TryGetValue(sourceKey, out var count))
            return;

        if (count <= 1)
            sourceCounts.Remove(sourceKey);
        else
            sourceCounts[sourceKey] = count - 1;
    }

    private bool TryGetFirstExpiry(
        out DateTimeOffset expiresAt,
        out HashSet<string> states)
    {
        using var enumerator = expiryIndex.GetEnumerator();
        if (!enumerator.MoveNext())
        {
            expiresAt = default;
            states = null!;
            return false;
        }

        expiresAt = enumerator.Current.Key;
        states = enumerator.Current.Value;
        return true;
    }

    private static bool FixedTimeEquals(string expected, string actual)
    {
        var left = Encoding.UTF8.GetBytes(expected);
        var right = Encoding.UTF8.GetBytes(actual);
        return left.Length == right.Length
            && CryptographicOperations.FixedTimeEquals(left, right);
    }
}
