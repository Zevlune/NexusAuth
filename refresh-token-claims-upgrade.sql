-- Incremental schema update for refresh token claim constraints.
-- Safe to run against an initialized NexusAuth database.

BEGIN;

ALTER TABLE nexusauth.refresh_tokens
    ADD COLUMN IF NOT EXISTS claims_json text;

COMMENT ON COLUMN nexusauth.refresh_tokens.claims_json IS '刷新令牌签发时确认的 OIDC Claims JSON 内容';

COMMIT;
