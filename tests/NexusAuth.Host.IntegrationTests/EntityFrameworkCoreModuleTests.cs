using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using NexusAuth.Persistence;
using Xunit;
using PersistenceDbContext = NexusAuth.Persistence.DbContext;

namespace NexusAuth.Host.IntegrationTests;

public sealed class EntityFrameworkCoreModuleTests
{
    [Fact]
    public void Missing_default_connection_string_throws_a_clear_exception_without_secrets()
    {
        var services = CreateServices(null);
        var module = new TestableEntityFrameworkCoreModule();

        var exception = Assert.Throws<InvalidOperationException>(
            () => module.RegisterDbContext(services));

        Assert.Contains("ConnectionStrings:Default", exception.Message);
        Assert.DoesNotContain("Password=", exception.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(" \t\r\n")]
    public void Empty_or_whitespace_default_connection_string_throws_a_clear_exception(string connectionString)
    {
        var services = CreateServices(connectionString);
        var module = new TestableEntityFrameworkCoreModule();

        var exception = Assert.Throws<InvalidOperationException>(
            () => module.RegisterDbContext(services));

        Assert.Contains("ConnectionStrings:Default", exception.Message);
        Assert.DoesNotContain("Password=", exception.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Nonblank_default_connection_string_is_preserved()
    {
        const string connectionString =
            "Host=localhost; Port=5432; Database=nexusauth; Username=test-user; Password=test-secret";
        var services = CreateServices(connectionString);
        var module = new TestableEntityFrameworkCoreModule();
        module.RegisterDbContext(services);
        module.RegisterPostgreSqlProvider(services);
        using var provider = services.BuildServiceProvider();
        using var scope = provider.CreateScope();

        var dbContext = scope.ServiceProvider.GetRequiredService<PersistenceDbContext>();

        Assert.Equal(connectionString, dbContext.Database.GetConnectionString());
    }

    private static IServiceCollection CreateServices(string? connectionString)
    {
        var configurationBuilder = new ConfigurationBuilder();
        if (connectionString is not null)
        {
            configurationBuilder.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["ConnectionStrings:Default"] = connectionString
            });
        }

        return new ServiceCollection()
            .AddSingleton<IConfiguration>(configurationBuilder.Build());
    }

    private sealed class TestableEntityFrameworkCoreModule : EntityFrameworkCoreModule
    {
        public void RegisterDbContext(IServiceCollection services) =>
            AddDbContextWithUnitOfWork(services);

        public void RegisterPostgreSqlProvider(IServiceCollection services) =>
            AddDbDriven(services);
    }
}
