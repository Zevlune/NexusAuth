using Luck.EntityFrameworkCore;
using Luck.EntityFrameworkCore.DbContextDrivenProvides;
using Luck.EntityFrameworkCore.PostgreSQL;
using Microsoft.Extensions.DependencyInjection;

namespace NexusAuth.Persistence;

public class EntityFrameworkCoreModule : EntityFrameworkCoreBaseModule
{
    protected override void AddDbContextWithUnitOfWork(IServiceCollection services)
    {
        var configuration = services.GetConfiguration();
        var connectionString = configuration["ConnectionStrings:Default"];

        if (string.IsNullOrWhiteSpace(connectionString))
        {
            throw new InvalidOperationException(
                "Connection string configuration 'ConnectionStrings:Default' is required and cannot be empty or whitespace.");
        }

        services.AddLuckDbContext<DbContext>(x =>
        {
            x.ConnectionString = connectionString;
            x.Type = DataBaseType.PostgreSql;
        });
    }

    protected override void AddDbDriven(IServiceCollection service)
    {
        service.AddPostgreSQLDriven();
    }
}
