-- One-time prompt=login and max_age reauthentication transactions.
-- Safe to reapply against an initialized NexusAuth database.

BEGIN;

CREATE TABLE IF NOT EXISTS nexusauth.authorization_reauthentication_requests (
    id                          uuid         NOT NULL,
    request_id_hash             varchar(43)  NOT NULL,
    browser_binding_hash        varchar(43)  NOT NULL,
    authorization_request_hash  varchar(43)  NOT NULL,
    authenticated_after         timestamptz  NOT NULL,
    user_id                     uuid,
    session_id                  uuid,
    created_at                  timestamptz  NOT NULL,
    expires_at                  timestamptz  NOT NULL,
    bound_at                    timestamptz,
    consumed_at                  timestamptz,
    CONSTRAINT pk_authorization_reauthentication_requests PRIMARY KEY (id),
    CONSTRAINT ck_reauth_requests_request_id_hash
        CHECK (request_id_hash ~ '^[A-Za-z0-9_-]{43}$'),
    CONSTRAINT ck_reauth_requests_auth_request_hash
        CHECK (authorization_request_hash ~ '^[A-Za-z0-9_-]{43}$'),
    CONSTRAINT ck_reauth_requests_browser_binding_hash
        CHECK (browser_binding_hash ~ '^[A-Za-z0-9_-]{43}$'),
    CONSTRAINT ck_reauth_requests_expiry_after_creation
        CHECK (expires_at > created_at),
    CONSTRAINT ck_reauth_requests_binding
        CHECK (
            (user_id IS NULL AND session_id IS NULL AND bound_at IS NULL)
            OR (user_id IS NOT NULL AND session_id IS NOT NULL AND bound_at IS NOT NULL)
        ),
    CONSTRAINT ck_reauth_requests_consumption
        CHECK (
            consumed_at IS NULL
            OR (
                user_id IS NOT NULL
                AND session_id IS NOT NULL
                AND bound_at IS NOT NULL
                AND consumed_at >= bound_at
            )
        )
);

-- Rolling upgrades may encounter the original table without the cookie binding.
-- Existing in-flight rows become unusable and are left for the normal cleanup job
-- instead of being deleted by a schema migration.
ALTER TABLE nexusauth.authorization_reauthentication_requests
    ADD COLUMN IF NOT EXISTS browser_binding_hash varchar(43);

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conrelid = 'nexusauth.authorization_reauthentication_requests'::regclass
          AND conname = 'ck_reauth_requests_browser_binding_hash'
    ) THEN
        ALTER TABLE nexusauth.authorization_reauthentication_requests
            ADD CONSTRAINT ck_reauth_requests_browser_binding_hash
            CHECK (
                browser_binding_hash IS NULL
                OR browser_binding_hash ~ '^[A-Za-z0-9_-]{43}$'
            );
    END IF;
END
$$;

CREATE UNIQUE INDEX IF NOT EXISTS ix_authorization_reauthentication_requests_request_id_hash
    ON nexusauth.authorization_reauthentication_requests (request_id_hash);
CREATE INDEX IF NOT EXISTS ix_authorization_reauthentication_requests_consume
    ON nexusauth.authorization_reauthentication_requests
        (request_id_hash, authorization_request_hash, user_id, session_id, consumed_at, expires_at);
CREATE INDEX IF NOT EXISTS ix_authorization_reauthentication_requests_expires_at
    ON nexusauth.authorization_reauthentication_requests (expires_at);

COMMIT;
