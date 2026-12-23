-- Incremental schema update for issue #94.
-- Safe to run against an initialized NexusAuth database.

BEGIN;

ALTER TABLE nexusauth.sso_sessions
    ADD COLUMN IF NOT EXISTS token_invalid_before timestamptz;

COMMENT ON COLUMN nexusauth.sso_sessions.token_invalid_before IS '该会话签发的早于此时间的令牌均视为无效';

COMMIT;
