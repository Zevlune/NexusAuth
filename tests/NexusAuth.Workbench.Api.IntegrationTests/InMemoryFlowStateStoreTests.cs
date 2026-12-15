using System.Collections;
using System.Diagnostics;
using System.Reflection;
using NexusAuth.Extension;
using Xunit;

namespace NexusAuth.Workbench.Api.IntegrationTests;

public sealed class InMemoryFlowStateStoreTests
{
    [Fact]
    public async Task TryTake_round_trips_complete_flow_once_and_keeps_wrong_binding_live()
    {
        var clock = new ManualTimeProvider();
        using var store = CreateStore(clock, capacity: 4);
        var flow = new FlowState(
            "browser-binding-fictional",
            "code-verifier-fictional",
            "nonce-fictional");

        await store.AddAsync("state-round-trip-fictional", flow);
        AssertIndexMatchesEntries(store);

        Assert.Null(
            await store.TryTakeAsync(
                "state-round-trip-fictional",
                "different-browser-binding-fictional"));
        AssertIndexMatchesEntries(store);

        Assert.Equal(
            flow,
            await store.TryTakeAsync(
                "state-round-trip-fictional",
                "browser-binding-fictional"));
        Assert.Null(
            await store.TryTakeAsync(
                "state-round-trip-fictional",
                "browser-binding-fictional"));
        AssertIndexMatchesEntries(store);
    }

    [Fact]
    public async Task Capacity_rejection_leaves_the_active_flow_consumable()
    {
        var clock = new ManualTimeProvider();
        using var store = CreateStore(clock, capacity: 1);
        var original = new FlowState(
            "active-browser-binding-fictional",
            "active-code-verifier-fictional",
            "active-nonce-fictional");

        await store.AddAsync("state-active-fictional", original);

        await Assert.ThrowsAsync<FlowStateCapacityExceededException>(
            () => store.AddAsync(
                "state-rejected-fictional",
                new FlowState("rejected-browser-binding-fictional")));

        AssertIndexMatchesEntries(store);
        Assert.Equal(
            original,
            await store.TryTakeAsync(
                "state-active-fictional",
                "active-browser-binding-fictional"));
        AssertIndexMatchesEntries(store);
    }

    [Fact]
    public async Task Per_source_quota_blocks_only_the_same_source_and_is_released()
    {
        var clock = new ManualTimeProvider();
        using var store = CreateStore(
            clock,
            capacity: 10,
            perSourceCapacity: 2,
            lifetime: TimeSpan.FromMinutes(10));
        var first = new FlowState("binding-a1", SourceKey: "source-a");
        var second = new FlowState("binding-a2", SourceKey: "source-a");
        var third = new FlowState("binding-a3", SourceKey: "source-a");
        var other = new FlowState("binding-b1", SourceKey: "source-b");

        await store.AddAsync("state-a1", first);
        await store.AddAsync("state-a2", second);

        await Assert.ThrowsAsync<FlowStateCapacityExceededException>(
            () => store.AddAsync("state-a3", third));
        await store.AddAsync("state-b1", other);

        Assert.Equal(
            first,
            await store.TryTakeAsync("state-a1", "binding-a1"));
        await store.AddAsync("state-a3", third);

        await store.RemoveAsync("state-a2");
        await store.AddAsync(
            "state-a4",
            new FlowState("binding-a4", SourceKey: "source-a"));

        clock.Advance(TimeSpan.FromMinutes(11));
        clock.FireCleanupTimer();

        await store.AddAsync("state-a5", new FlowState("binding-a5", SourceKey: "source-a"));
        AssertIndexMatchesEntries(store);
    }

    [Fact]
    public async Task Timer_reclaims_expired_buckets_without_removing_active_flow()
    {
        var clock = new ManualTimeProvider();
        using var store = CreateStore(
            clock,
            capacity: 2,
            lifetime: TimeSpan.FromMinutes(10));
        var active = new FlowState("active-browser-binding-fictional");

        await store.AddAsync(
            "state-expired-fictional",
            new FlowState("expired-browser-binding-fictional"));
        clock.Advance(TimeSpan.FromMinutes(5));
        await store.AddAsync("state-active-fictional", active);
        clock.Advance(TimeSpan.FromMinutes(6));

        clock.FireCleanupTimer();

        AssertIndexMatchesEntries(store);
        Assert.Null(
            await store.TryTakeAsync(
                "state-expired-fictional",
                "expired-browser-binding-fictional"));

        await store.AddAsync(
            "state-replacement-fictional",
            new FlowState("replacement-browser-binding-fictional"));
        Assert.Equal(
            active,
            await store.TryTakeAsync(
                "state-active-fictional",
                "active-browser-binding-fictional"));
        Assert.Equal(
            new FlowState("replacement-browser-binding-fictional"),
            await store.TryTakeAsync(
                "state-replacement-fictional",
                "replacement-browser-binding-fictional"));
        AssertIndexMatchesEntries(store);
    }

    [Fact]
    public async Task Remove_deletes_state_and_its_empty_expiry_bucket()
    {
        var clock = new ManualTimeProvider();
        using var store = CreateStore(clock, capacity: 1);

        await store.AddAsync(
            "state-removable-fictional",
            new FlowState("removable-browser-binding-fictional"));
        AssertIndexMatchesEntries(store);

        await store.RemoveAsync("state-removable-fictional");

        AssertIndexMatchesEntries(store);
        Assert.Null(
            await store.TryTakeAsync(
                "state-removable-fictional",
                "removable-browser-binding-fictional"));
        await store.AddAsync(
            "state-after-remove-fictional",
            new FlowState("after-remove-browser-binding-fictional"));
        AssertIndexMatchesEntries(store);
    }

    [Fact]
    public async Task Repeated_add_and_consume_reuses_fixed_capacity()
    {
        var clock = new ManualTimeProvider();
        using var store = CreateStore(
            clock,
            capacity: 1,
            lifetime: TimeSpan.FromHours(1));
        var flow = new FlowState(
            "recurring-browser-binding-fictional",
            "recurring-code-verifier-fictional",
            "recurring-nonce-fictional");

        for (var iteration = 0; iteration < 2_000; iteration++)
        {
            await store.AddAsync("state-recurring-fictional", flow);
            Assert.Equal(
                flow,
                await store.TryTakeAsync(
                    "state-recurring-fictional",
                    "recurring-browser-binding-fictional"));
        }

        AssertIndexMatchesEntries(store);
    }

    [Fact]
    public async Task Add_tail_remains_fast_with_many_distinct_live_expiries()
    {
        var clock = new ManualTimeProvider();
        using var store = CreateStore(
            clock,
            capacity: 100_000,
            lifetime: TimeSpan.FromHours(1));
        var flow = new FlowState("performance-browser-binding-fictional");

        for (var index = 0; index < 60_000; index++)
        {
            await store.AddAsync($"state-filled-{index:D6}", flow);
            clock.Advance(TimeSpan.FromTicks(1));
        }

        var stopwatch = Stopwatch.StartNew();
        for (var index = 60_000; index < 62_000; index++)
        {
            await store.AddAsync($"state-filled-{index:D6}", flow);
            clock.Advance(TimeSpan.FromTicks(1));
        }

        stopwatch.Stop();

        Assert.True(
            stopwatch.Elapsed < TimeSpan.FromSeconds(10),
            $"The additional adds took {stopwatch.Elapsed.TotalMilliseconds:F0} ms.");
        AssertIndexMatchesEntries(store);
    }

    private static InMemoryFlowStateStore CreateStore(
        TimeProvider clock,
        int capacity,
        int perSourceCapacity = 100,
        TimeSpan? lifetime = null) =>
        new(
            Microsoft.Extensions.Options.Options.Create(
                new OpenIdConnectFlowStateOptions
                {
                    Capacity = capacity,
                    PerSourceCapacity = perSourceCapacity,
                    Lifetime = lifetime ?? TimeSpan.FromMinutes(10),
                }),
            clock);

    private static void AssertIndexMatchesEntries(InMemoryFlowStateStore store)
    {
        var entries = GetPrivateField(store, "entries");
        var expiryIndex = GetPrivateField(store, "expiryIndex");
        var indexedCount = 0;

        foreach (var bucket in (IEnumerable)expiryIndex)
        {
            var bucketValue = bucket?
                .GetType()
                .GetProperty("Value", BindingFlags.Instance | BindingFlags.Public)
                ?.GetValue(bucket)
                ?? throw new InvalidOperationException(
                    "The expiry index bucket did not expose a value.");
            var bucketCount = GetCount(bucketValue);
            Assert.True(
                bucketCount > 0,
                "The expiry index contained an empty bucket.");
            indexedCount += bucketCount;
        }

        Assert.Equal(GetCount(entries), indexedCount);
    }

    private static object GetPrivateField(
        InMemoryFlowStateStore store,
        string fieldName) =>
        store
            .GetType()
            .GetField(fieldName, BindingFlags.Instance | BindingFlags.NonPublic)
            ?.GetValue(store)
        ?? throw new InvalidOperationException(
            $"The store did not expose the {fieldName} field.");

    private static int GetCount(object value) =>
        (int)(
            value
                .GetType()
                .GetProperty("Count", BindingFlags.Instance | BindingFlags.Public)
                ?.GetValue(value)
            ?? throw new InvalidOperationException(
                "The collection did not expose a count."));

    private sealed class ManualTimeProvider : TimeProvider
    {
        private readonly List<ManualTimer> timers = [];
        private DateTimeOffset utcNow =
            new(2042, 3, 14, 1, 15, 9, TimeSpan.Zero);

        public override DateTimeOffset GetUtcNow() => utcNow;

        public override ITimer CreateTimer(
            TimerCallback callback,
            object? state,
            TimeSpan dueTime,
            TimeSpan period)
        {
            var timer = new ManualTimer(callback, state);
            timers.Add(timer);
            return timer;
        }

        public void Advance(TimeSpan duration) => utcNow += duration;

        public void FireCleanupTimer() => Assert.Single(timers).Fire();
    }

    private sealed class ManualTimer(
        TimerCallback callback,
        object? state) : ITimer
    {
        private bool disposed;

        public bool Change(TimeSpan dueTime, TimeSpan period) => !disposed;

        public void Dispose() => disposed = true;

        public ValueTask DisposeAsync()
        {
            Dispose();
            return ValueTask.CompletedTask;
        }

        public void Fire()
        {
            if (!disposed)
                callback(state);
        }
    }
}
