-- SCIM provisioning ownership and per-connection externalId uniqueness.
-- Safe to re-run against an initialized NexusAuth database.
--
-- Existing users keep provisioned_by_credential_id = NULL. They are hidden from
-- every SCIM credential instead of being assigned to an inferred connection.
-- After verifying the owning credential, assign legacy SCIM users explicitly:
--
--   UPDATE nexusauth.users
--   SET provisioned_by_credential_id = '<credential-uuid>'
--   WHERE id = '<user-uuid>'
--     AND provisioned_by_credential_id IS NULL;
--
-- PostgreSQL xmin remains the optimistic concurrency token for users and SCIM
-- credentials; no regular version column is required.

BEGIN;

SET LOCAL search_path TO nexusauth;

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS provisioned_by_credential_id uuid;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'fk_users_provisioned_by_credential'
          AND conrelid = 'nexusauth.users'::regclass
    ) THEN
        ALTER TABLE nexusauth.users
            ADD CONSTRAINT fk_users_provisioned_by_credential
            FOREIGN KEY (provisioned_by_credential_id)
            REFERENCES nexusauth.scim_service_principal_credentials (id)
            ON DELETE SET NULL;
    END IF;
END
$$;

COMMENT ON COLUMN nexusauth.users.provisioned_by_credential_id IS
    'SCIM credential that provisioned and owns this user. NULL users are outside every SCIM credential scope.';

DROP INDEX IF EXISTS ix_users_external_id;

CREATE UNIQUE INDEX IF NOT EXISTS ix_users_external_id
    ON nexusauth.users (external_id)
    WHERE external_id IS NOT NULL
      AND provisioned_by_credential_id IS NULL;

CREATE UNIQUE INDEX IF NOT EXISTS ix_users_provisioned_by_credential_id_external_id
    ON nexusauth.users (provisioned_by_credential_id, external_id)
    WHERE provisioned_by_credential_id IS NOT NULL
      AND external_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS ix_users_provisioned_by_credential_id
    ON nexusauth.users (provisioned_by_credential_id)
    WHERE provisioned_by_credential_id IS NOT NULL;

COMMIT;
