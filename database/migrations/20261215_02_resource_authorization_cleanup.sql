-- Cleans resource scopes and authorization records whose API resource no
-- longer exists. This closes historical resurrection paths before the
-- application-level transactional cleanup is deployed.
-- Safe to reapply against an initialized NexusAuth database (idempotent).

\set ON_ERROR_STOP on

BEGIN;

DELETE FROM nexusauth.client_api_resources association
WHERE NOT EXISTS (
        SELECT 1
        FROM nexusauth.oauth_clients client
        WHERE client.id = association.client_id
    )
   OR NOT EXISTS (
        SELECT 1
        FROM nexusauth.api_resources resource
        WHERE resource.id = association.api_resource_id
    );

-- Preserve standard OIDC scopes and every scope whose API resource still
-- exists. Remove only non-standard scopes that no longer map to a resource.
WITH standard_scopes(scope) AS (
    VALUES
        ('openid'),
        ('profile'),
        ('email'),
        ('phone'),
        ('address'),
        ('offline_access')
),
client_scopes AS (
    SELECT
        client.id,
        requested_scope.value AS scope,
        requested_scope.position
    FROM nexusauth.oauth_clients client
    LEFT JOIN LATERAL jsonb_array_elements_text(
        CASE
            WHEN jsonb_typeof(client.allowed_scopes) = 'array' THEN client.allowed_scopes
            ELSE '[]'::jsonb
        END
    ) WITH ORDINALITY AS requested_scope(value, position) ON TRUE
),
cleaned_scopes AS (
    SELECT
        client_scope.id,
        COALESCE(
            jsonb_agg(client_scope.scope ORDER BY client_scope.position)
                FILTER (
                    WHERE client_scope.scope IS NOT NULL
                      AND (
                          EXISTS (
                              SELECT 1
                              FROM standard_scopes standard
                              WHERE standard.scope = client_scope.scope
                          )
                          OR EXISTS (
                              SELECT 1
                              FROM nexusauth.api_resources resource
                              WHERE resource.audience = client_scope.scope
                          )
                      )
                ),
            '[]'::jsonb
        ) AS allowed_scopes
    FROM client_scopes client_scope
    GROUP BY client_scope.id
)
UPDATE nexusauth.oauth_clients client
SET allowed_scopes = cleaned.allowed_scopes
FROM cleaned_scopes cleaned
WHERE client.id = cleaned.id
  AND client.allowed_scopes IS DISTINCT FROM cleaned.allowed_scopes;

WITH standard_scopes(scope) AS (
    VALUES
        ('openid'),
        ('profile'),
        ('email'),
        ('phone'),
        ('address'),
        ('offline_access')
),
orphaned_grants AS (
    SELECT authorization_code.id
    FROM nexusauth.authorization_codes authorization_code
    CROSS JOIN LATERAL unnest(
        regexp_split_to_array(btrim(authorization_code.scope), '[[:space:]]+')
    ) AS requested_scope(scope)
    WHERE NOT EXISTS (
            SELECT 1
            FROM standard_scopes standard
            WHERE standard.scope = requested_scope.scope
        )
      AND NOT EXISTS (
            SELECT 1
            FROM nexusauth.api_resources resource
            WHERE resource.audience = requested_scope.scope
        )
    GROUP BY authorization_code.id
)
UPDATE nexusauth.authorization_codes authorization_code
SET is_used = true
FROM orphaned_grants orphaned
WHERE authorization_code.id = orphaned.id
  AND NOT authorization_code.is_used;

WITH standard_scopes(scope) AS (
    VALUES
        ('openid'),
        ('profile'),
        ('email'),
        ('phone'),
        ('address'),
        ('offline_access')
),
orphaned_grants AS (
    SELECT refresh_token.id
    FROM nexusauth.refresh_tokens refresh_token
    CROSS JOIN LATERAL unnest(
        regexp_split_to_array(btrim(refresh_token.scope), '[[:space:]]+')
    ) AS requested_scope(scope)
    WHERE NOT EXISTS (
            SELECT 1
            FROM standard_scopes standard
            WHERE standard.scope = requested_scope.scope
        )
      AND NOT EXISTS (
            SELECT 1
            FROM nexusauth.api_resources resource
            WHERE resource.audience = requested_scope.scope
        )
    GROUP BY refresh_token.id
)
UPDATE nexusauth.refresh_tokens refresh_token
SET is_revoked = true
FROM orphaned_grants orphaned
WHERE refresh_token.id = orphaned.id
  AND NOT refresh_token.is_revoked;

WITH standard_scopes(scope) AS (
    VALUES
        ('openid'),
        ('profile'),
        ('email'),
        ('phone'),
        ('address'),
        ('offline_access')
),
orphaned_grants AS (
    SELECT device_authorization.id
    FROM nexusauth.device_authorizations device_authorization
    CROSS JOIN LATERAL unnest(
        regexp_split_to_array(btrim(device_authorization.scope), '[[:space:]]+')
    ) AS requested_scope(scope)
    WHERE NOT EXISTS (
            SELECT 1
            FROM standard_scopes standard
            WHERE standard.scope = requested_scope.scope
        )
      AND NOT EXISTS (
            SELECT 1
            FROM nexusauth.api_resources resource
            WHERE resource.audience = requested_scope.scope
        )
    GROUP BY device_authorization.id
)
UPDATE nexusauth.device_authorizations device_authorization
SET status = 'Denied'
FROM orphaned_grants orphaned
WHERE device_authorization.id = orphaned.id
  AND device_authorization.status IN ('Pending', 'Approved');

WITH standard_scopes(scope) AS (
    VALUES
        ('openid'),
        ('profile'),
        ('email'),
        ('phone'),
        ('address'),
        ('offline_access')
),
orphaned_grants AS (
    SELECT consent_grant.id
    FROM nexusauth.consent_grants consent_grant
    CROSS JOIN LATERAL unnest(
        regexp_split_to_array(btrim(consent_grant.scope_normalized), '[[:space:]]+')
    ) AS requested_scope(scope)
    WHERE NOT EXISTS (
            SELECT 1
            FROM standard_scopes standard
            WHERE standard.scope = requested_scope.scope
        )
      AND NOT EXISTS (
            SELECT 1
            FROM nexusauth.api_resources resource
            WHERE resource.audience = requested_scope.scope
        )
    GROUP BY consent_grant.id
)
DELETE FROM nexusauth.consent_grants consent_grant
USING orphaned_grants orphaned
WHERE consent_grant.id = orphaned.id;

COMMIT;
