-- Remove the previously proposed user foreign key from remembered consent
-- grants. This migration preserves all existing grant data, including rows
-- whose user no longer exists.
-- Safe to reapply whether nexusauth.consent_grants is present or absent.

BEGIN;

ALTER TABLE IF EXISTS nexusauth.consent_grants
    DROP CONSTRAINT IF EXISTS fk_consent_grants_user;

COMMIT;
