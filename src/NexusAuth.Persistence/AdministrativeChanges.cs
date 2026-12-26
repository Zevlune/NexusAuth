namespace NexusAuth.Persistence;

/// <summary>Collects server identifiers and redacted differences for one administrative request.</summary>
public sealed class AdministrativeChanges : IDisposable
{
    private readonly DbContext db;
    private readonly HashSet<string> changes = new(StringComparer.Ordinal);

    public AdministrativeChanges(DbContext db)
    {
        this.db = db;
        db.SavingChanges += Capture;
    }

    public Guid? TargetId { get; private set; }
    public Guid? CredentialId { get; private set; }
    public string Summary => string.Join(", ", changes.Order(StringComparer.Ordinal));

    private void Capture(object? sender, SavingChangesEventArgs args)
    {
        foreach (var entry in db.ChangeTracker.Entries())
        {
            if (entry.State is not (EntityState.Added or EntityState.Modified or EntityState.Deleted)
                || entry.Entity is not (OAuthClient or OAuthClientSecret or ClientApiResource
                    or ApiResource or User or ScimServicePrincipalCredential or OpenApiCredential))
                continue;

            if (entry.Entity is OAuthClientSecret secret)
            {
                TargetId ??= secret.ClientId;
                if (entry.State == EntityState.Added)
                    CredentialId = secret.Id;
            }
            else if (entry.Entity is not ClientApiResource)
            {
                TargetId ??= (Guid)entry.Property("Id").CurrentValue!;
                if (entry.Entity is ScimServicePrincipalCredential or OpenApiCredential)
                    CredentialId = TargetId;
            }

            var entity = entry.Metadata.ClrType.Name;
            if (entry.State != EntityState.Modified)
            {
                changes.Add($"{entity}.{entry.State}");
                continue;
            }

            foreach (var field in entry.Properties.Where(p => p.IsModified && p.Metadata.Name != "UpdatedAt"))
            {
                // Never stringify arbitrary values, including callback URLs, credentials or user data.
                var detail = (field.OriginalValue, field.CurrentValue) switch
                {
                    (bool before, bool after) => $" {before}->{after}",
                    (IEnumerable<string> before, IEnumerable<string> after) =>
                        $" +{after.Except(before).Count()} -{before.Except(after).Count()}",
                    _ => " changed"
                };
                changes.Add($"{entity}.{field.Metadata.Name}{detail}");
            }
        }
    }

    public void Dispose() => db.SavingChanges -= Capture;
}
