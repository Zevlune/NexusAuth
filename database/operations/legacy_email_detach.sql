-- Run inside the review session's maintenance transaction. Never infer approval from a missing record.
WITH detached AS (
    UPDATE nexusauth.users u
    SET email = NULL, updated_at = statement_timestamp(),
        token_invalid_before = greatest(statement_timestamp(), u.token_invalid_before + interval '1 microsecond')
    FROM pg_temp.legacy_email_review r
    WHERE u.id = r.user_id AND u.xmin = r.row_version
      AND u.updated_at = r.reviewed_version AND (NOT u.is_system_account OR r.alternate_access_checked)
      AND r.approved_for_detach AND NOT r.ownership_verified
      AND r.source IN ('self_registration', 'managed', 'unknown')
      AND u.email IS NOT NULL AND u.provisioned_by_credential_id IS NULL
    RETURNING u.id
), sessions AS (
    UPDATE nexusauth.sso_sessions SET revoked_at = statement_timestamp()
    WHERE user_id IN (SELECT id FROM detached) AND revoked_at IS NULL
    RETURNING id
), tokens AS (
    UPDATE nexusauth.refresh_tokens SET is_revoked = true
    WHERE user_id IN (SELECT id FROM detached) AND NOT is_revoked
    RETURNING id
)
SELECT (SELECT count(*) FROM detached) AS detached_accounts,
       (SELECT count(*) FROM sessions) AS revoked_sessions,
       (SELECT count(*) FROM tokens) AS revoked_refresh_tokens;
