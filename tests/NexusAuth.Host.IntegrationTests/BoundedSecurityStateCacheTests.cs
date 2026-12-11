using System.Diagnostics;
using NexusAuth.Application.Services.Security;
using Xunit;

namespace NexusAuth.Host.IntegrationTests;

public sealed class BoundedSecurityStateCacheTests
{
    [Fact]
    public void Capacity_exhaustion_rejects_new_state_without_evicting_active_state()
    {
        var cache = new BoundedSecurityStateCache<bool>(2);
        var now = new DateTimeOffset(2026, 10, 9, 0, 0, 0, TimeSpan.Zero);

        Assert.True(cache.TryAdd("first", true, now, TimeSpan.FromMinutes(5)));
        Assert.True(cache.TryAdd("second", true, now, TimeSpan.FromMinutes(5)));
        Assert.False(cache.TryAdd("third", true, now, TimeSpan.FromMinutes(5)));

        Assert.True(cache.TryGet("first", now, TimeSpan.FromMinutes(5), out _));
        Assert.True(cache.TryGet("second", now, TimeSpan.FromMinutes(5), out _));
        Assert.False(cache.TryGet("third", now, TimeSpan.FromMinutes(5), out _));
    }

    [Fact]
    public void Expired_state_is_reclaimed_while_active_state_remains()
    {
        var cache = new BoundedSecurityStateCache<bool>(2);
        var now = new DateTimeOffset(2026, 10, 9, 0, 0, 0, TimeSpan.Zero);

        Assert.True(cache.TryAdd("short", true, now, TimeSpan.FromMinutes(1)));
        Assert.True(cache.TryAdd("long", true, now, TimeSpan.FromMinutes(10)));

        now += TimeSpan.FromMinutes(1);

        Assert.True(cache.TryAdd("replacement", true, now, TimeSpan.FromMinutes(5)));
        Assert.False(cache.TryGet("short", now, TimeSpan.FromMinutes(5), out _));
        Assert.True(cache.TryGet("long", now, TimeSpan.FromMinutes(5), out _));
        Assert.True(cache.TryGet("replacement", now, TimeSpan.FromMinutes(5), out _));
    }

    [Fact]
    public void Access_refreshes_sliding_expiration()
    {
        var cache = new BoundedSecurityStateCache<bool>(1);
        var now = new DateTimeOffset(2026, 10, 9, 0, 0, 0, TimeSpan.Zero);
        var lifetime = TimeSpan.FromMinutes(1);

        Assert.True(cache.TryAdd("state", true, now, lifetime));
        now += TimeSpan.FromSeconds(50);
        Assert.True(cache.TryGet("state", now, lifetime, out _));

        now += TimeSpan.FromSeconds(50);
        Assert.True(cache.TryGet("state", now, lifetime, out _));

        now += TimeSpan.FromMinutes(1);
        Assert.False(cache.TryGet("state", now, lifetime, out _));
    }

    [Fact]
    public async Task Concurrent_add_for_one_key_has_exactly_one_winner()
    {
        var cache = new BoundedSecurityStateCache<bool>(1);
        var now = new DateTimeOffset(2026, 10, 9, 0, 0, 0, TimeSpan.Zero);
        using var start = new ManualResetEventSlim();

        var attempts = Enumerable.Range(0, 32)
            .Select(_ => Task.Run(() =>
            {
                start.Wait();
                return cache.TryAdd("nonce", true, now, TimeSpan.FromMinutes(1));
            }))
            .ToArray();

        start.Set();
        var results = await Task.WhenAll(attempts);

        Assert.Single(results, result => result);
        Assert.Equal(31, results.Count(result => !result));
    }

    [Fact]
    public void Repeated_sliding_renewal_keeps_one_expiration_record_per_active_state()
    {
        var cache = new BoundedSecurityStateCache<bool>(1);
        var now = new DateTimeOffset(2026, 10, 9, 0, 0, 0, TimeSpan.Zero);
        var lifetime = TimeSpan.FromMinutes(5);

        Assert.True(cache.TryAdd("state", true, now, lifetime));
        for (var renewal = 0; renewal < 20_000; renewal++)
        {
            now += TimeSpan.FromSeconds(1);
            Assert.True(cache.TryGet("state", now, lifetime, out _));
        }

        Assert.Equal(1, cache.Count);
        Assert.Equal(1, cache.ExpirationIndexCount);
        Assert.False(cache.TryAdd("overflow", true, now, lifetime));

        now += lifetime;
        Assert.True(cache.TryAdd("replacement", true, now, lifetime));
        Assert.Equal(1, cache.Count);
        Assert.Equal(1, cache.ExpirationIndexCount);
    }

    [Fact]
    public void Expiration_changes_and_removals_preserve_active_entries()
    {
        var cache = new BoundedSecurityStateCache<bool>(3);
        var now = new DateTimeOffset(2026, 10, 9, 0, 0, 0, TimeSpan.Zero);

        Assert.True(cache.TryAdd("early", true, now, TimeSpan.FromMinutes(1)));
        Assert.True(cache.TryAdd("middle", true, now, TimeSpan.FromMinutes(5)));
        Assert.True(cache.TryAdd("late", true, now, TimeSpan.FromMinutes(10)));

        Assert.True(cache.TryGet("early", now, TimeSpan.FromMinutes(20), out _));
        Assert.True(cache.TryRemove("late", out _));
        now += TimeSpan.FromMinutes(1);
        Assert.True(cache.TryAdd("replacement", true, now, TimeSpan.FromMinutes(30)));
        Assert.True(cache.TrySet("middle", true, now, TimeSpan.FromMinutes(2)));

        now += TimeSpan.FromMinutes(5);
        Assert.False(cache.TryGet("middle", now, TimeSpan.FromMinutes(5), out _));
        Assert.True(cache.TryGet("early", now, TimeSpan.FromMinutes(20), out _));
        Assert.True(cache.TryGet("replacement", now, TimeSpan.FromMinutes(30), out _));
        Assert.Equal(2, cache.Count);
        Assert.Equal(2, cache.ExpirationIndexCount);
    }

    [Fact]
    public void Large_unique_key_capacity_avoids_linear_scanning()
    {
        const int capacity = 20_000;
        var cache = new BoundedSecurityStateCache<bool>(capacity);
        var now = new DateTimeOffset(2026, 10, 9, 0, 0, 0, TimeSpan.Zero);
        var lifetime = TimeSpan.FromHours(1);
        var stopwatch = Stopwatch.StartNew();

        for (var index = 0; index < capacity; index++)
            Assert.True(cache.TryAdd($"key-{index}", true, now, lifetime));

        stopwatch.Stop();

        Assert.Equal(capacity, cache.Count);
        Assert.Equal(capacity, cache.ExpirationIndexCount);
        Assert.False(cache.TryAdd("overflow", true, now, lifetime));
        Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(10),
            $"{capacity:N0} unique inserts took {stopwatch.Elapsed}.");
    }
}
