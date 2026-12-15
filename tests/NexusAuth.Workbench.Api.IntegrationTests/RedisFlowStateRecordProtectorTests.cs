using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.DependencyInjection;
using NexusAuth.Extension;
using Xunit;

namespace NexusAuth.Workbench.Api.IntegrationTests;

public sealed class RedisFlowStateRecordProtectorTests
{
    [Fact]
    public void Protected_record_round_trips_without_exposing_plaintext()
    {
        var provider = new EphemeralDataProtectionProvider();
        var protector = new RedisFlowStateRecordProtector(provider);
        var flow = new FlowState("binding", "verifier-value", "nonce-value");

        var record = protector.Protect(flow);

        Assert.StartsWith(
            $"v2|{RedisFlowStateRecordProtector.HashBinding("binding")}|",
            record);
        Assert.DoesNotContain("verifier-value", record, StringComparison.Ordinal);
        Assert.DoesNotContain("nonce-value", record, StringComparison.Ordinal);
        Assert.Equal(
            flow,
            protector.UnprotectOrBindingOnly(record, "binding"));
    }

    [Fact]
    public void Empty_protected_segment_round_trips_as_binding_only()
    {
        var provider = new EphemeralDataProtectionProvider();
        var protector = new RedisFlowStateRecordProtector(provider);

        var record = protector.Protect(new FlowState("binding"));

        Assert.EndsWith("|", record, StringComparison.Ordinal);
        Assert.Equal(
            new FlowState("binding"),
            protector.UnprotectOrBindingOnly(record, "binding"));
    }

    [Fact]
    public void Source_quota_key_is_hashed_in_the_prefix_and_encrypted_in_details()
    {
        var provider = new EphemeralDataProtectionProvider();
        var protector = new RedisFlowStateRecordProtector(provider);
        var flow = new FlowState(
            "binding",
            "verifier-value",
            "nonce-value",
            "source-key-value");

        var record = protector.Protect(flow);

        Assert.StartsWith(
            $"v3|{RedisFlowStateRecordProtector.HashBinding("binding")}|"
            + $"{RedisFlowStateRecordProtector.HashBinding("source-key-value")}|",
            record);
        Assert.True(RedisFlowStateRecordProtector.TryGetSourceHash(record, out _));
        Assert.DoesNotContain("source-key-value", record, StringComparison.Ordinal);
        Assert.Equal(
            flow,
            protector.UnprotectOrBindingOnly(record, "binding"));
    }

    [Fact]
    public void Raw_binding_hash_is_read_as_a_binding_only_record()
    {
        var provider = new EphemeralDataProtectionProvider();
        var protector = new RedisFlowStateRecordProtector(provider);
        var bindingHash = RedisFlowStateRecordProtector.HashBinding("binding");

        Assert.True(
            RedisFlowStateRecordProtector.TryGetBindingHash(
                bindingHash,
                out var parsedBindingHash));
        Assert.Equal(bindingHash, parsedBindingHash);
        Assert.Equal(
            new FlowState("binding"),
            protector.UnprotectOrBindingOnly(bindingHash, "binding"));
    }

    [Fact]
    public void Corrupt_or_undecryptable_records_fail_closed()
    {
        var protectorProvider = new EphemeralDataProtectionProvider();
        var wrongProvider = new EphemeralDataProtectionProvider();
        var protector = new RedisFlowStateRecordProtector(protectorProvider);
        var bindingHash = RedisFlowStateRecordProtector.HashBinding("binding");
        var protectedRecord = protector.Protect(
            new FlowState("binding", "verifier-value", "nonce-value"));

        Assert.Equal(
            new FlowState("binding"),
            protector.UnprotectOrBindingOnly(
                $"v2|{bindingHash}|not-base64!",
                "binding"));
        Assert.Equal(
            new FlowState("binding"),
            new RedisFlowStateRecordProtector(wrongProvider)
                .UnprotectOrBindingOnly(protectedRecord, "binding"));
    }

    [Fact]
    public void Oversized_records_fail_closed_and_cannot_be_protected()
    {
        var provider = new EphemeralDataProtectionProvider();
        var protector = new RedisFlowStateRecordProtector(provider);
        var bindingHash = RedisFlowStateRecordProtector.HashBinding("binding");

        Assert.Equal(
            new FlowState("binding"),
            protector.UnprotectOrBindingOnly(
                $"v2|{bindingHash}|{new string('A', RedisFlowStateRecordProtector.MaxRecordBytes)}",
                "binding"));
        Assert.Throws<ArgumentException>(
            () => protector.Protect(
                new FlowState(
                    "binding",
                    new string('v', RedisFlowStateRecordProtector.MaxRecordBytes),
                    "nonce-value")));
    }

    [Fact]
    public void Records_can_be_unprotected_by_another_provider_using_the_same_temporary_key_ring()
    {
        var keyRingDirectory = Directory.CreateTempSubdirectory(
            "nexusauth-flow-state-dp-tests-").FullName;
        try
        {
            const string applicationName = "NexusAuth.FlowState.Tests";
            using var firstProvider = CreateDataProtectionProvider(
                keyRingDirectory,
                applicationName);
            using var secondProvider = CreateDataProtectionProvider(
                keyRingDirectory,
                applicationName);
            var first = new RedisFlowStateRecordProtector(
                firstProvider.GetRequiredService<IDataProtectionProvider>());
            var second = new RedisFlowStateRecordProtector(
                secondProvider.GetRequiredService<IDataProtectionProvider>());
            var flow = new FlowState("binding", "verifier-value", "nonce-value");

            var record = first.Protect(flow);

            Assert.Equal(
                flow,
                second.UnprotectOrBindingOnly(record, "binding"));
        }
        finally
        {
            Directory.Delete(keyRingDirectory, recursive: true);
        }
    }

    [Fact]
    public void Flow_state_registration_reuses_a_host_data_protection_provider()
    {
        var dataProtectionProvider = new EphemeralDataProtectionProvider();
        var services = new ServiceCollection();
        services.AddSingleton<IDataProtectionProvider>(dataProtectionProvider);

        services.AddOpenIdConnectFlowState();

        using var provider = services.BuildServiceProvider();
        Assert.Same(
            dataProtectionProvider,
            provider.GetRequiredService<IDataProtectionProvider>());
    }

    private static ServiceProvider CreateDataProtectionProvider(
        string keyRingDirectory,
        string applicationName)
    {
        var services = new ServiceCollection();
        services
            .AddDataProtection()
            .SetApplicationName(applicationName)
            .PersistKeysToFileSystem(new DirectoryInfo(keyRingDirectory));
        return services.BuildServiceProvider();
    }
}
