-- Persistent Workbench administrative write audits.
-- Stores only redacted server-derived metadata and GUID identifiers.
-- Safe to reapply against an initialized NexusAuth database (idempotent).

\set ON_ERROR_STOP on

BEGIN;

CREATE TABLE IF NOT EXISTS nexusauth.administrative_audit_logs (
    id              uuid            NOT NULL,
    occurred_at     timestamptz     NOT NULL,
    audit_outcome   varchar(16)     NOT NULL,
    audit_action    varchar(128)    NOT NULL,
    actor_id        uuid,
    authentication  varchar(16)     NOT NULL,
    http_method     varchar(8)      NOT NULL,
    status_code     integer         NOT NULL,
    target_id       uuid,
    credential_id   uuid,
    route           varchar(256)    NOT NULL,
    trace_id        varchar(128)    NOT NULL,
    CONSTRAINT pk_administrative_audit_logs PRIMARY KEY (id),
    CONSTRAINT ck_administrative_audit_logs_outcome
        CHECK (audit_outcome IN ('Succeeded', 'Denied', 'Failed', 'Faulted')),
    CONSTRAINT ck_administrative_audit_logs_authentication
        CHECK (authentication IN ('Bearer', 'Cookie', 'Anonymous', 'Unknown')),
    CONSTRAINT ck_administrative_audit_logs_http_method
        CHECK (http_method IN ('POST', 'PUT', 'PATCH', 'DELETE')),
    CONSTRAINT ck_administrative_audit_logs_status_code
        CHECK (status_code BETWEEN 100 AND 599)
);

CREATE INDEX IF NOT EXISTS ix_administrative_audit_logs_occurred_at
    ON nexusauth.administrative_audit_logs (occurred_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS ix_administrative_audit_logs_action_occurred_at
    ON nexusauth.administrative_audit_logs (audit_action, occurred_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS ix_administrative_audit_logs_actor_occurred_at
    ON nexusauth.administrative_audit_logs (actor_id, occurred_at DESC, id DESC)
    WHERE actor_id IS NOT NULL;

COMMIT;
