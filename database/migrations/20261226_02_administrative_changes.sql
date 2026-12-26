BEGIN;
ALTER TABLE nexusauth.administrative_audit_logs
    ADD COLUMN IF NOT EXISTS changes varchar(2048) NOT NULL DEFAULT '',
    DROP CONSTRAINT IF EXISTS ck_administrative_audit_logs_authentication;
ALTER TABLE nexusauth.administrative_audit_logs
    ADD CONSTRAINT ck_administrative_audit_logs_authentication
        CHECK (authentication IN ('Bearer', 'Cookie', 'Anonymous', 'Unknown', 'SCIM'));
COMMIT;
