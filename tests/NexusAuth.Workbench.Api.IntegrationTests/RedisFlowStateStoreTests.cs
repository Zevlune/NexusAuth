using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.DependencyInjection;
using NexusAuth.Extension;
using StackExchange.Redis;
using Xunit;

namespace NexusAuth.Workbench.Api.IntegrationTests;

public sealed class RedisFlowStateStoreTests
{
    internal const string ConnectionVariable = "NEXUSAUTH_TEST_REDIS";

    [RedisFlowFact]
    public async Task Scoped_providers_share_browser_bound_state_across_instances()
    {
        var prefix = NewPrefix();
        var dataProtection = new EphemeralDataProtectionProvider();
        using var first = CreateProvider(prefix, dataProtection: dataProtection);
        using var second = CreateProvider(prefix, dataProtection: dataProtection);
        using var login = first.CreateScope();
        using var callback = second.CreateScope();
        var writer = login.ServiceProvider.GetRequiredService<IFlowStateStore>();
        var reader = callback.ServiceProvider.GetRequiredService<IFlowStateStore>();

        Assert.NotSame(writer, reader);
        Assert.Same(
            writer,
            login.ServiceProvider.GetRequiredService<IFlowStateStore>());
        Assert.Null(login.ServiceProvider.GetService<RedisFlowStateStore>());

        var flow = new FlowState("binding", "verifier", "nonce");
        await writer.AddAsync("state", flow);

        var database = first
            .GetRequiredService<IConnectionMultiplexer>()
            .GetDatabase();
        var recordsKey = RecordsKey(prefix);
        var expiriesKey = ExpiriesKey(prefix);
        Assert.Equal(1, await database.HashLengthAsync(recordsKey));
        Assert.Equal(1, await database.SortedSetLengthAsync(expiriesKey));

        var record = (string?)await database.HashGetAsync(recordsKey, "state");
        Assert.NotNull(record);
        Assert.StartsWith($"v2|{HashBinding("binding")}|", record);
        Assert.DoesNotContain("verifier", record, StringComparison.Ordinal);
        Assert.DoesNotContain("nonce", record, StringComparison.Ordinal);

        foreach (var key in new[] { recordsKey, expiriesKey })
        {
            var ttl = await database.KeyTimeToLiveAsync(key);
            Assert.NotNull(ttl);
            Assert.True(ttl > TimeSpan.Zero);
        }

        Assert.Null(await reader.TryTakeAsync("state", "wrong-browser"));
        Assert.Equal(
            flow,
            await reader.TryTakeAsync("state", "binding"));
        Assert.Null(await writer.TryTakeAsync("state", "binding"));
        Assert.False(await database.HashExistsAsync(recordsKey, "state"));
        Assert.False((await database.SortedSetScoreAsync(expiriesKey, "state")).HasValue);
    }

    [RedisFlowFact]
    public async Task Wrong_binding_does_not_consume_state()
    {
        var prefix = NewPrefix();
        using var provider = CreateProvider(prefix);
        using var scope = provider.CreateScope();
        var store = scope.ServiceProvider.GetRequiredService<IFlowStateStore>();
        var database = provider
            .GetRequiredService<IConnectionMultiplexer>()
            .GetDatabase();
        var recordsKey = RecordsKey(prefix);
        var expiriesKey = ExpiriesKey(prefix);
        var flow = new FlowState("binding", "verifier", "nonce");

        await store.AddAsync("wrong-binding", flow);

        Assert.Null(await store.TryTakeAsync("wrong-binding", "other-binding"));
        Assert.True(await database.HashExistsAsync(recordsKey, "wrong-binding"));
        Assert.True(
            (await database.SortedSetScoreAsync(expiriesKey, "wrong-binding")).HasValue);
        Assert.Equal(
            flow,
            await store.TryTakeAsync("wrong-binding", "binding"));
        Assert.False(await database.HashExistsAsync(recordsKey, "wrong-binding"));
        Assert.False(
            (await database.SortedSetScoreAsync(expiriesKey, "wrong-binding")).HasValue);
    }

    [RedisFlowFact]
    public async Task Per_source_quota_is_shared_across_replicas_and_released_on_consume_or_remove()
    {
        var prefix = NewPrefix();
        var dataProtection = new EphemeralDataProtectionProvider();
        using var first = CreateProvider(
            prefix,
            capacity: 10,
            perSourceCapacity: 2,
            dataProtection: dataProtection);
        using var second = CreateProvider(
            prefix,
            capacity: 10,
            perSourceCapacity: 2,
            dataProtection: dataProtection);
        using var firstScope = first.CreateScope();
        using var secondScope = second.CreateScope();
        var firstStore = firstScope.ServiceProvider.GetRequiredService<IFlowStateStore>();
        var secondStore = secondScope.ServiceProvider.GetRequiredService<IFlowStateStore>();
        var firstFlow = new FlowState("binding-a1", SourceKey: "source-a");
        var secondFlow = new FlowState("binding-a2", SourceKey: "source-a");
        var database = first
            .GetRequiredService<IConnectionMultiplexer>()
            .GetDatabase();
        var sourceUsageKey = SourceUsageKey(prefix);

        await firstStore.AddAsync("state-a1", firstFlow);
        await secondStore.AddAsync("state-a2", secondFlow);

        await Assert.ThrowsAsync<FlowStateCapacityExceededException>(
            () => secondStore.AddAsync(
                "state-a3",
                new FlowState("binding-a3", SourceKey: "source-a")));
        await firstStore.AddAsync(
            "state-b1",
            new FlowState("binding-b1", SourceKey: "source-b"));
        Assert.Equal(
            2,
            (long)await database.HashGetAsync(
                sourceUsageKey,
                HashBinding("source-a")));

        Assert.Null(await secondStore.TryTakeAsync("state-a1", "wrong-binding"));
        Assert.Equal(
            2,
            (long)await database.HashGetAsync(
                sourceUsageKey,
                HashBinding("source-a")));
        Assert.Equal(
            firstFlow,
            await secondStore.TryTakeAsync("state-a1", "binding-a1"));
        Assert.Equal(
            1,
            (long)await database.HashGetAsync(
                sourceUsageKey,
                HashBinding("source-a")));

        await firstStore.RemoveAsync("state-a2");
        Assert.False(await database.HashExistsAsync(
            sourceUsageKey,
            HashBinding("source-a")));
        await secondStore.AddAsync(
            "state-a3",
            new FlowState("binding-a3", SourceKey: "source-a"));
    }

    [RedisFlowFact]
    public async Task Expired_source_flows_release_quota_during_cleanup()
    {
        var prefix = NewPrefix();
        using var provider = CreateProvider(prefix, capacity: 10, perSourceCapacity: 1);
        using var scope = provider.CreateScope();
        var store = scope.ServiceProvider.GetRequiredService<IFlowStateStore>();
        var database = provider
            .GetRequiredService<IConnectionMultiplexer>()
            .GetDatabase();
        var recordsKey = RecordsKey(prefix);
        var expiriesKey = ExpiriesKey(prefix);
        var sourceUsageKey = SourceUsageKey(prefix);

        await store.AddAsync(
            "expired-source",
            new FlowState("expired-binding", SourceKey: "source-expiring"));
        await database.SortedSetAddAsync(expiriesKey, "expired-source", 0);

        await store.AddAsync(
            "replacement-source",
            new FlowState("replacement-binding", SourceKey: "source-expiring"));

        Assert.False(await database.HashExistsAsync(recordsKey, "expired-source"));
        Assert.Equal(
            1,
            (long)await database.HashGetAsync(
                sourceUsageKey,
                HashBinding("source-expiring")));
    }

    [RedisFlowFact]
    public async Task Raw_v2_binding_record_is_consumable_once_with_null_extras()
    {
        var prefix = NewPrefix();
        using var provider = CreateProvider(prefix);
        using var scope = provider.CreateScope();
        var store = scope.ServiceProvider.GetRequiredService<IFlowStateStore>();
        var database = provider
            .GetRequiredService<IConnectionMultiplexer>()
            .GetDatabase();
        var recordsKey = RecordsKey(prefix);
        var expiriesKey = ExpiriesKey(prefix);

        await database.HashSetAsync(
            recordsKey,
            "legacy",
            HashBinding("legacy-binding"));
        await database.SortedSetAddAsync(
            expiriesKey,
            "legacy",
            DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeMilliseconds());

        var result = await store.TryTakeAsync("legacy", "legacy-binding");

        Assert.Equal(new FlowState("legacy-binding"), result);
        Assert.False(await database.HashExistsAsync(recordsKey, "legacy"));
        Assert.False((await database.SortedSetScoreAsync(expiriesKey, "legacy")).HasValue);
        Assert.Null(await store.TryTakeAsync("legacy", "legacy-binding"));
    }

    [RedisFlowFact]
    public async Task Corrupt_envelope_is_consumed_and_returns_binding_only()
    {
        var prefix = NewPrefix();
        using var provider = CreateProvider(prefix);
        using var scope = provider.CreateScope();
        var store = scope.ServiceProvider.GetRequiredService<IFlowStateStore>();
        var database = provider
            .GetRequiredService<IConnectionMultiplexer>()
            .GetDatabase();
        var recordsKey = RecordsKey(prefix);
        var expiriesKey = ExpiriesKey(prefix);

        await database.HashSetAsync(
            recordsKey,
            "corrupt",
            $"v2|{HashBinding("binding")}|not-base64!");
        await database.SortedSetAddAsync(
            expiriesKey,
            "corrupt",
            DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeMilliseconds());

        Assert.Equal(
            new FlowState("binding"),
            await store.TryTakeAsync("corrupt", "binding"));
        Assert.False(await database.HashExistsAsync(recordsKey, "corrupt"));
        Assert.False((await database.SortedSetScoreAsync(expiriesKey, "corrupt")).HasValue);
        Assert.Null(await store.TryTakeAsync("corrupt", "binding"));
    }

    [RedisFlowFact]
    public async Task Undecryptable_envelope_is_consumed_and_returns_binding_only()
    {
        var prefix = NewPrefix();
        var writerProtection = new EphemeralDataProtectionProvider();
        var readerProtection = new EphemeralDataProtectionProvider();
        using var provider = CreateProvider(prefix, dataProtection: readerProtection);
        using var scope = provider.CreateScope();
        var store = scope.ServiceProvider.GetRequiredService<IFlowStateStore>();
        var database = provider
            .GetRequiredService<IConnectionMultiplexer>()
            .GetDatabase();
        var recordsKey = RecordsKey(prefix);
        var expiriesKey = ExpiriesKey(prefix);
        var writer = new RedisFlowStateRecordProtector(writerProtection);
        var record = writer.Protect(
            new FlowState("binding", "verifier", "nonce"));

        await database.HashSetAsync(recordsKey, "undecryptable", record);
        await database.SortedSetAddAsync(
            expiriesKey,
            "undecryptable",
            DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeMilliseconds());

        Assert.Equal(
            new FlowState("binding"),
            await store.TryTakeAsync("undecryptable", "binding"));
        Assert.False(await database.HashExistsAsync(recordsKey, "undecryptable"));
        Assert.False(
            (await database.SortedSetScoreAsync(expiriesKey, "undecryptable")).HasValue);
    }

    [RedisFlowFact]
    public async Task Oversized_envelope_is_consumed_and_returns_binding_only()
    {
        var prefix = NewPrefix();
        using var provider = CreateProvider(prefix);
        using var scope = provider.CreateScope();
        var store = scope.ServiceProvider.GetRequiredService<IFlowStateStore>();
        var database = provider
            .GetRequiredService<IConnectionMultiplexer>()
            .GetDatabase();
        var recordsKey = RecordsKey(prefix);
        var expiriesKey = ExpiriesKey(prefix);
        var oversized = string.Concat(
            $"v2|{HashBinding("binding")}|",
            new string('A', RedisFlowStateRecordProtector.MaxRecordBytes));

        await database.HashSetAsync(recordsKey, "oversized", oversized);
        await database.SortedSetAddAsync(
            expiriesKey,
            "oversized",
            DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeMilliseconds());

        Assert.Equal(
            new FlowState("binding"),
            await store.TryTakeAsync("oversized", "binding"));
        Assert.False(await database.HashExistsAsync(recordsKey, "oversized"));
        Assert.False((await database.SortedSetScoreAsync(expiriesKey, "oversized")).HasValue);
    }

    [RedisFlowFact]
    public async Task Concurrent_callbacks_consume_exactly_once()
    {
        var prefix = NewPrefix();
        using var first = CreateProvider(prefix);
        using var second = CreateProvider(prefix);
        using var a = first.CreateScope();
        using var b = second.CreateScope();
        var stores = new[]
        {
            a.ServiceProvider.GetRequiredService<IFlowStateStore>(),
            b.ServiceProvider.GetRequiredService<IFlowStateStore>(),
        };

        await stores[0].AddAsync("race", new FlowState("binding"));
        var results = await Task.WhenAll(
            Enumerable.Range(0, 64)
                .Select(i => stores[i % 2].TryTakeAsync("race", "binding")));

        Assert.Single(results, value => value is not null);
    }

    [RedisFlowFact]
    public async Task Expired_state_releases_capacity_and_cannot_be_consumed()
    {
        using var provider = CreateProvider(
            NewPrefix(),
            capacity: 1,
            lifetime: TimeSpan.FromMilliseconds(100));
        using var scope = provider.CreateScope();
        var store = scope.ServiceProvider.GetRequiredService<IFlowStateStore>();

        await store.AddAsync("expired", new FlowState("old-binding"));
        await Assert.ThrowsAsync<FlowStateCapacityExceededException>(
            () => store.AddAsync("full", new FlowState("new-binding")));
        await Task.Delay(250);

        Assert.Null(await store.TryTakeAsync("expired", "old-binding"));
        await store.AddAsync("replacement", new FlowState("new-binding"));
        Assert.Equal(
            new FlowState("new-binding"),
            await store.TryTakeAsync("replacement", "new-binding"));
    }

    [RedisFlowFact]
    public async Task Capacity_rejection_preserves_the_active_state()
    {
        var prefix = NewPrefix();
        using var provider = CreateProvider(prefix, capacity: 1);
        using var scope = provider.CreateScope();
        var store = scope.ServiceProvider.GetRequiredService<IFlowStateStore>();
        var database = provider
            .GetRequiredService<IConnectionMultiplexer>()
            .GetDatabase();
        var flow = new FlowState("active-binding", "verifier", "nonce");

        await store.AddAsync("active", flow);
        await Assert.ThrowsAsync<FlowStateCapacityExceededException>(
            () => store.AddAsync("rejected", new FlowState("rejected-binding")));

        Assert.True(
            await database.HashExistsAsync(RecordsKey(prefix), "active"));
        Assert.True(
            (await database.SortedSetScoreAsync(ExpiriesKey(prefix), "active")).HasValue);
        Assert.Equal(
            flow,
            await store.TryTakeAsync("active", "active-binding"));
        Assert.Null(await store.TryTakeAsync("rejected", "rejected-binding"));
    }

    [RedisFlowFact]
    public async Task Capacity_is_enforced_atomically_across_instances()
    {
        var prefix = NewPrefix();
        using var first = CreateProvider(prefix, capacity: 4);
        using var second = CreateProvider(prefix, capacity: 4);
        using var a = first.CreateScope();
        using var b = second.CreateScope();
        var stores = new[]
        {
            a.ServiceProvider.GetRequiredService<IFlowStateStore>(),
            b.ServiceProvider.GetRequiredService<IFlowStateStore>(),
        };

        var results = await Task.WhenAll(
            Enumerable.Range(0, 32)
                .Select(async i =>
                {
                    try
                    {
                        await stores[i % 2]
                            .AddAsync(i.ToString(), new FlowState("binding"));
                        return true;
                    }
                    catch (FlowStateCapacityExceededException)
                    {
                        return false;
                    }
                }));

        Assert.Equal(4, results.Count(added => added));
        foreach (var i in Enumerable.Range(0, 32))
            await stores[0].RemoveAsync(i.ToString());

        await stores[1].AddAsync("after-cleanup", new FlowState("binding"));
        Assert.Equal(
            new FlowState("binding"),
            await stores[0].TryTakeAsync("after-cleanup", "binding"));
    }

    [RedisFlowFact]
    public async Task Duplicate_state_is_rejected_and_removal_frees_capacity()
    {
        using var provider = CreateProvider(NewPrefix(), capacity: 2);
        using var scope = provider.CreateScope();
        var store = scope.ServiceProvider.GetRequiredService<IFlowStateStore>();

        await store.AddAsync("same", new FlowState("original-binding"));
        await Assert.ThrowsAsync<InvalidOperationException>(
            () => store.AddAsync("same", new FlowState("replacement-binding")));

        await store.RemoveAsync("same");
        await store.AddAsync("same", new FlowState("new-binding"));
        Assert.Equal(
            new FlowState("new-binding"),
            await store.TryTakeAsync("same", "new-binding"));
    }

    [RedisFlowFact]
    public async Task Remove_deletes_the_record_and_expiry_member()
    {
        var prefix = NewPrefix();
        using var provider = CreateProvider(prefix);
        using var scope = provider.CreateScope();
        var store = scope.ServiceProvider.GetRequiredService<IFlowStateStore>();
        var database = provider
            .GetRequiredService<IConnectionMultiplexer>()
            .GetDatabase();

        await store.AddAsync(
            "removed",
            new FlowState("binding", "verifier", "nonce"));
        await store.RemoveAsync("removed");

        Assert.False(await database.HashExistsAsync(RecordsKey(prefix), "removed"));
        Assert.False(
            (await database.SortedSetScoreAsync(ExpiriesKey(prefix), "removed")).HasValue);
    }

    [RedisFlowFact]
    public async Task V2_keys_ignore_v1_data_and_share_one_hash_tag()
    {
        var prefix = NewPrefix();
        using var provider = CreateProvider(prefix);
        using var scope = provider.CreateScope();
        var store = scope.ServiceProvider.GetRequiredService<IFlowStateStore>();
        var database = provider
            .GetRequiredService<IConnectionMultiplexer>()
            .GetDatabase();
        var v1RecordsKey = LegacyRecordsKey(prefix);
        var v1ExpiriesKey = LegacyExpiriesKey(prefix);
        var v2RecordsKey = RecordsKey(prefix);
        var v2ExpiriesKey = ExpiriesKey(prefix);

        await database.HashSetAsync(
            v1RecordsKey,
            "v1-state",
            HashBinding("v1-binding"));
        await database.SortedSetAddAsync(
            v1ExpiriesKey,
            "v1-state",
            DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeMilliseconds());

        Assert.Null(await store.TryTakeAsync("v1-state", "v1-binding"));
        Assert.True(await database.HashExistsAsync(v1RecordsKey, "v1-state"));
        Assert.True(
            (await database.SortedSetScoreAsync(v1ExpiriesKey, "v1-state")).HasValue);
        Assert.Equal($"{{{prefix}}}:v2:records", v2RecordsKey.ToString());
        Assert.Equal($"{{{prefix}}}:v2:expiries", v2ExpiriesKey.ToString());
        Assert.StartsWith($"{{{prefix}}}:v2:", v2RecordsKey.ToString());
        Assert.StartsWith($"{{{prefix}}}:v2:", v2ExpiriesKey.ToString());
        Assert.NotEqual(v1RecordsKey.ToString(), v2RecordsKey.ToString());
        Assert.NotEqual(v1ExpiriesKey.ToString(), v2ExpiriesKey.ToString());

        await store.AddAsync("v2-state", new FlowState("v2-binding"));

        Assert.Equal(1, await database.HashLengthAsync(v1RecordsKey));
        Assert.Equal(1, await database.SortedSetLengthAsync(v1ExpiriesKey));
        Assert.Equal(1, await database.HashLengthAsync(v2RecordsKey));
        Assert.Equal(1, await database.SortedSetLengthAsync(v2ExpiriesKey));
    }

    [RedisFlowFact]
    public async Task Prefixes_isolate_applications_with_identical_state()
    {
        using var first = CreateProvider(NewPrefix());
        using var second = CreateProvider(NewPrefix());
        using var a = first.CreateScope();
        using var b = second.CreateScope();
        var one = a.ServiceProvider.GetRequiredService<IFlowStateStore>();
        var two = b.ServiceProvider.GetRequiredService<IFlowStateStore>();

        await one.AddAsync("same", new FlowState("binding-one"));
        Assert.Null(await two.TryTakeAsync("same", "binding-one"));

        await two.AddAsync("same", new FlowState("binding-two"));
        Assert.Equal(
            new FlowState("binding-one"),
            await one.TryTakeAsync("same", "binding-one"));
        Assert.Equal(
            new FlowState("binding-two"),
            await two.TryTakeAsync("same", "binding-two"));
    }

    [RedisFlowFact]
    public async Task Shared_redis_isolates_app_prefixes_while_app_replicas_share_capacity_and_consumption()
    {
        var applicationRoot = NewPrefix();
        var firstAppPrefix = applicationRoot + ":first";
        var secondAppPrefix = applicationRoot + ":second";
        using var firstReplica = CreateProvider(firstAppPrefix, capacity: 2);
        using var secondReplica = CreateProvider(firstAppPrefix, capacity: 2);
        using var otherApp = CreateProvider(secondAppPrefix, capacity: 2);
        using var firstScope = firstReplica.CreateScope();
        using var secondScope = secondReplica.CreateScope();
        using var otherScope = otherApp.CreateScope();
        var firstApp = firstScope.ServiceProvider.GetRequiredService<IFlowStateStore>();
        var firstAppReplica = secondScope.ServiceProvider.GetRequiredService<IFlowStateStore>();
        var secondApp = otherScope.ServiceProvider.GetRequiredService<IFlowStateStore>();

        await firstApp.AddAsync("same-state", new FlowState("first-binding"));
        await secondApp.AddAsync("same-state", new FlowState("second-binding"));

        Assert.Null(await secondApp.TryTakeAsync("same-state", "first-binding"));
        Assert.Null(await firstApp.TryTakeAsync("same-state", "second-binding"));
        Assert.Equal(
            new FlowState("first-binding"),
            await firstAppReplica.TryTakeAsync("same-state", "first-binding"));
        Assert.Null(await firstApp.TryTakeAsync("same-state", "first-binding"));

        await firstApp.AddAsync("replica-capacity", new FlowState("binding"));
        await firstAppReplica.AddAsync("shared-capacity", new FlowState("binding"));
        await Assert.ThrowsAsync<FlowStateCapacityExceededException>(
            () => firstAppReplica.AddAsync("replica-overflow", new FlowState("binding")));

        await secondApp.AddAsync("other-app-capacity", new FlowState("binding"));
        Assert.Equal(
            new FlowState("second-binding"),
            await secondApp.TryTakeAsync("same-state", "second-binding"));
        Assert.Equal(
            new FlowState("binding"),
            await firstApp.TryTakeAsync("shared-capacity", "binding"));
    }

    [RedisFlowFact]
    public async Task Existing_interface_connection_is_reused_and_not_disposed()
    {
        var services = new ServiceCollection();
        services.AddSingleton<IConnectionMultiplexer>(
            _ => ConnectionMultiplexer.Connect(Connection()));
        services.AddOpenIdConnectFlowState().UseRedis();

        using var provider = services.BuildServiceProvider(Validation());
        var connection = provider.GetRequiredService<IConnectionMultiplexer>();
        using (var scope = provider.CreateScope())
        {
            _ = scope.ServiceProvider.GetRequiredService<IFlowStateStore>();
            Assert.Same(
                connection,
                scope.ServiceProvider.GetRequiredService<IConnectionMultiplexer>());
        }

        Assert.True(connection.IsConnected);
        Assert.Null(provider.GetService<ConnectionMultiplexer>());
    }

    [RedisFlowFact]
    public async Task Thousands_of_expired_flows_are_cleaned_without_lua_overflow()
    {
        var prefix = NewPrefix();
        using var provider = CreateProvider(prefix, capacity: 20_000);
        using var scope = provider.CreateScope();
        var store = scope.ServiceProvider.GetRequiredService<IFlowStateStore>();
        await store.AddAsync("survivor", new FlowState("binding"));

        var database = provider
            .GetRequiredService<IConnectionMultiplexer>()
            .GetDatabase();
        var recordsKey = RecordsKey(prefix);
        var expiriesKey = ExpiriesKey(prefix);

        await database.HashSetAsync(
            recordsKey,
            Enumerable.Range(0, 10_000)
                .Select(i => new HashEntry("expired-" + i, "expired-payload"))
                .ToArray());
        await database.SortedSetAddAsync(
            expiriesKey,
            Enumerable.Range(0, 10_000)
                .Select(i => new SortedSetEntry("expired-" + i, 0))
                .ToArray());

        Assert.Equal(
            new FlowState("binding"),
            await store.TryTakeAsync("survivor", "binding"));
        Assert.False(await database.KeyExistsAsync(recordsKey));
        Assert.False(await database.KeyExistsAsync(expiriesKey));
    }

    [RedisFlowFact]
    public async Task Cancelled_operations_do_not_write_or_consume_state()
    {
        using var provider = CreateProvider(NewPrefix());
        using var scope = provider.CreateScope();
        var store = scope.ServiceProvider.GetRequiredService<IFlowStateStore>();
        var ct = new CancellationToken(canceled: true);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => store.AddAsync("cancelled", new FlowState("binding"), ct));
        Assert.Null(await store.TryTakeAsync("cancelled", "binding"));

        await store.AddAsync("valid", new FlowState("binding"));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => store.TryTakeAsync("valid", "binding", ct));
        Assert.Equal(
            new FlowState("binding"),
            await store.TryTakeAsync("valid", "binding"));
    }

    private static ServiceProvider CreateProvider(
        string prefix,
        int capacity = 10_000,
        int perSourceCapacity = 100,
        TimeSpan? lifetime = null,
        IDataProtectionProvider? dataProtection = null)
    {
        var services = new ServiceCollection();
        services.AddSingleton(
            dataProtection ?? new EphemeralDataProtectionProvider());
        services.Configure<OpenIdConnectFlowStateOptions>(options =>
        {
            options.Capacity = capacity;
            options.PerSourceCapacity = perSourceCapacity;
            options.Lifetime = lifetime ?? TimeSpan.FromMinutes(1);
        });
        services
            .AddOpenIdConnectFlowState()
            .UseRedis(options =>
            {
                options.Configuration = Connection();
                options.KeyPrefix = prefix;
            });
        return services.BuildServiceProvider(Validation());
    }

    private static ServiceProviderOptions Validation() => new()
    {
        ValidateScopes = true,
        ValidateOnBuild = true,
    };

    private static string NewPrefix() =>
        "NexusAuth:di-test:" + Guid.NewGuid().ToString("N");

    private static string Connection() =>
        Environment.GetEnvironmentVariable(ConnectionVariable)!;

    private static string HashBinding(string browserBinding) =>
        RedisFlowStateRecordProtector.HashBinding(browserBinding);

    private static RedisKey RecordsKey(string prefix) =>
        $"{{{prefix}}}:v2:records";

    private static RedisKey ExpiriesKey(string prefix) =>
        $"{{{prefix}}}:v2:expiries";

    private static RedisKey SourceUsageKey(string prefix) =>
        $"{{{prefix}}}:v2:sources";

    private static RedisKey LegacyRecordsKey(string prefix) =>
        $"{{{prefix}}}:records";

    private static RedisKey LegacyExpiriesKey(string prefix) =>
        $"{{{prefix}}}:expiries";
}

public sealed class RedisFlowFactAttribute : FactAttribute
{
    public RedisFlowFactAttribute()
    {
        if (string.IsNullOrWhiteSpace(
                Environment.GetEnvironmentVariable(
                    RedisFlowStateStoreTests.ConnectionVariable)))
        {
            Skip =
                $"Set {RedisFlowStateStoreTests.ConnectionVariable} to run isolated Redis flow-state regressions.";
        }
    }
}
