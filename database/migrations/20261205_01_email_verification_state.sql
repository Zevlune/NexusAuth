-- Shared email verification challenge state.
-- Safe to re-run against a database initialized by production-init.sql.
-- This migration intentionally does not create or drop the historical
-- nexusauth.email_verification_rate_limits table.

BEGIN;

CREATE TABLE IF NOT EXISTS nexusauth.email_verification_challenges (
    challenge_key     varchar(128)  NOT NULL,
    normalized_email  varchar(256)  NOT NULL,
    purpose           varchar(64)   NOT NULL,
    salt              bytea         NOT NULL,
    code_hash         bytea         NOT NULL,
    expires_at        timestamptz   NOT NULL,
    failed_attempts   integer       NOT NULL DEFAULT 0,
    created_at        timestamptz   NOT NULL,
    CONSTRAINT pk_email_verification_challenges PRIMARY KEY (challenge_key),
    CONSTRAINT ck_email_verification_challenges_key
        CHECK (length(challenge_key) > 0),
    CONSTRAINT ck_email_verification_challenges_email
        CHECK (length(normalized_email) > 0),
    CONSTRAINT ck_email_verification_challenges_purpose
        CHECK (length(purpose) > 0),
    CONSTRAINT ck_email_verification_challenges_salt
        CHECK (octet_length(salt) > 0),
    CONSTRAINT ck_email_verification_challenges_code_hash
        CHECK (octet_length(code_hash) = 32),
    CONSTRAINT ck_email_verification_challenges_failed_attempts
        CHECK (failed_attempts >= 0),
    CONSTRAINT ck_email_verification_challenges_expiry
        CHECK (expires_at > created_at)
);

CREATE INDEX IF NOT EXISTS ix_email_verification_challenges_expires_at
    ON nexusauth.email_verification_challenges (expires_at);
CREATE INDEX IF NOT EXISTS ix_email_verification_challenges_email_expires_at
    ON nexusauth.email_verification_challenges (normalized_email, expires_at);

COMMIT;
