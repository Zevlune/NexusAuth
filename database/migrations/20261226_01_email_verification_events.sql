BEGIN;
CREATE TABLE IF NOT EXISTS nexusauth.email_verification_events (
    email_hash bytea NOT NULL,
    is_failure boolean NOT NULL,
    occurred_at timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_email_verification_events_budget
    ON nexusauth.email_verification_events (email_hash, is_failure, occurred_at);
CREATE INDEX IF NOT EXISTS ix_email_verification_events_cleanup
    ON nexusauth.email_verification_events (occurred_at);
COMMIT;
