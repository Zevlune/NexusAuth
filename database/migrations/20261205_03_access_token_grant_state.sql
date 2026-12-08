-- Mutable client and resource authorization cutoffs for online access-token checks.
-- Tokens issued at or before the stored instant must be treated as inactive.

BEGIN;

ALTER TABLE nexusauth.oauth_clients
    ADD COLUMN IF NOT EXISTS access_tokens_invalid_before timestamptz;

ALTER TABLE nexusauth.api_resources
    ADD COLUMN IF NOT EXISTS access_tokens_invalid_before timestamptz;

COMMIT;
