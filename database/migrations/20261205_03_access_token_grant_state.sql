-- Mutable client and resource authorization cutoffs for online access-token checks.
-- Tokens issued at or before the stored instant must be treated as inactive.

BEGIN;

ALTER TABLE nexusauth.oauth_clients
    ADD COLUMN IF NOT EXISTS access_tokens_invalid_before timestamptz;

ALTER TABLE nexusauth.api_resources
    ADD COLUMN IF NOT EXISTS access_tokens_invalid_before timestamptz;

COMMENT ON COLUMN nexusauth.oauth_clients.access_tokens_invalid_before IS '该客户端在此时间及之前签发的访问令牌均视为无效';
COMMENT ON COLUMN nexusauth.api_resources.access_tokens_invalid_before IS '面向该资源在此时间及之前签发的访问令牌均视为无效';

COMMIT;
