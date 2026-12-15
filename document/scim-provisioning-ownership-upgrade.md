# SCIM Provisioning Ownership and Contact Invalidation Upgrade

This change covers issues #50, #54, and #100 without relying on a real identity provider, container, or external service during regression testing.

## Data Model and Authorization

- `nexusauth.users.provisioned_by_credential_id` records the SCIM credential that created and owns a provisioned user.
- SCIM list, get, replace, patch, and delete operations are scoped to the authenticated credential. Local users, system accounts, unowned legacy users, and users owned by another credential are omitted or treated as not found.
- `external_id` is unique per SCIM credential for provisioned users. Non-SCIM users retain the previous global uniqueness behavior.
- Deleting a credential row sets ownership to `NULL`; affected users remain in the directory but become inaccessible to every SCIM credential.
- Each credential represents one provisioning connection. A replacement or newly rotated credential is a distinct connection and does not inherit existing users; reassign ownership explicitly if that is intended.

## Partial Updates and Optimistic Concurrency

- User and SCIM credential rows use PostgreSQL `xmin` as the optimistic concurrency token.
- SCIM ETags are derived from the user's `xmin` value.
- SCIM PUT/PATCH persist tracked changes instead of marking every column modified, so old snapshots cannot overwrite password hashes, security epochs, lockouts, activation state, scopes, or revocation timestamps.
- Credential use records only `last_used_at` with a targeted SQL update. Revocation remains a targeted terminal update.

## Security Contact Invalidation

Email and phone number are sign-in identifiers. While a user belongs to a SCIM credential, public email-code login and password recovery are disabled for that user. Provisioned email is a directory attribute and does not establish mailbox ownership. A real, normalized change to either field performs the same invalidation in the administration UI, SCIM, and the existing self-service email flow:

- advances `users.token_invalid_before`, invalidating older access tokens and outstanding verification challenges bound to the previous epoch;
- revokes all refresh tokens for that user;
- revokes all SSO sessions for that user.

Profile-only changes, such as nickname, names, title, locale, and timezone, and normalized no-op contact writes do not revoke unrelated users or sessions. Other users' credentials are never touched.

## Existing Database Upgrade

Back up the database, verify the target connection, and apply:

```bash
psql "$NEXUSAUTH_DATABASE_URL" -v ON_ERROR_STOP=1 \
  -f database/migrations/20261215_01_scim_provisioning_ownership.sql
```

The migration is transactional and safe to re-run. It adds the ownership column, the credential foreign key, the ownership lookup index, and both external ID unique indexes.

Existing rows intentionally remain unowned because the historical provisioning credential cannot be inferred safely. Review `nexusauth.scim_service_principal_credentials`, then assign verified legacy users explicitly:

```sql
UPDATE nexusauth.users
SET provisioned_by_credential_id = '<credential-uuid>'
WHERE id = '<user-uuid>'
  AND provisioned_by_credential_id IS NULL;
```

For a fresh database, merge the same changes into `production-init.sql`:

- add `users.provisioned_by_credential_id uuid`;
- change `ix_users_external_id` into the partial unique index limited to `provisioned_by_credential_id IS NULL`;
- add the unique `(provisioned_by_credential_id, external_id)` partial index;
- add the partial `ix_users_provisioned_by_credential_id` lookup index;
- add `fk_users_provisioned_by_credential` after `scim_service_principal_credentials` is created, because `users` precedes it in the current initialization script.

These SCIM-specific initialization changes are intentionally omitted from `production-init.sql` in this task and must be merged by the repository owner.

## Local Verification

The dedicated regressions use in-memory repository and service doubles plus EF model metadata only:

```bash
dotnet test --filter FullyQualifiedName~Scim
```
