-- Session-local review sheet. Use the actual end of unverified registration in UTC.
CREATE TEMP TABLE legacy_email_review AS
SELECT id AS user_id, xmin AS row_version, updated_at AS reviewed_version, is_system_account,
       CASE WHEN email IS NULL THEN 'no_email'
            WHEN provisioned_by_credential_id IS NOT NULL THEN 'scim'
            ELSE 'unknown' END AS source,
       false AS ownership_verified, false AS approved_for_detach, false AS alternate_access_checked
FROM nexusauth.users
WHERE created_at <= current_setting('nexusauth.email_cutoff')::timestamptz;

ALTER TABLE legacy_email_review ADD PRIMARY KEY (user_id),
    ADD CHECK (source IN ('no_email', 'scim', 'self_registration', 'managed', 'unknown')),
    ADD CHECK (NOT approved_for_detach OR
        (NOT ownership_verified AND source IN ('self_registration', 'managed', 'unknown')
         AND (NOT is_system_account OR alternate_access_checked)));

CREATE TEMP VIEW legacy_email_summary AS
SELECT source, ownership_verified, is_system_account, approved_for_detach, count(*) AS accounts
FROM legacy_email_review
GROUP BY source, ownership_verified, is_system_account, approved_for_detach;

SELECT * FROM legacy_email_summary ORDER BY source;
