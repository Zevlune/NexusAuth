-- Independent, idempotent consent persistence upgrade.
-- Apply with:
--   psql "$NEXUSAUTH_CONNECTION_STRING" -v ON_ERROR_STOP=1 -f consent-store-upgrade.sql

BEGIN;

CREATE SCHEMA IF NOT EXISTS nexusauth;

COMMENT ON SCHEMA nexusauth IS 'NexusAuth 身份认证、授权、令牌和用户数据模式';

CREATE TABLE IF NOT EXISTS nexusauth.consent_requests (
    id                  uuid            NOT NULL,
    request_id_hash     varchar(43)     NOT NULL,
    user_id             uuid            NOT NULL,
    query               text            NOT NULL,
    status              varchar(32)     NOT NULL,
    remember            boolean         NOT NULL,
    created_at          timestamptz     NOT NULL,
    expires_at          timestamptz     NOT NULL,
    approved_at         timestamptz,
    consumed_at         timestamptz,
    CONSTRAINT pk_consent_requests PRIMARY KEY (id),
    CONSTRAINT ck_consent_requests_request_id_hash_base64url
        CHECK (request_id_hash ~ '^[A-Za-z0-9_-]{43}$'),
    CONSTRAINT ck_consent_requests_expiry_after_creation
        CHECK (expires_at > created_at),
    CONSTRAINT ck_consent_requests_status
        CHECK (status IN ('Pending', 'Approved', 'Denied', 'Consumed')),
    CONSTRAINT ck_consent_requests_state_timestamps
        CHECK (
            (status = 'Pending' AND approved_at IS NULL AND consumed_at IS NULL)
            OR (status = 'Approved' AND approved_at IS NOT NULL AND consumed_at IS NULL)
            OR (status = 'Denied' AND approved_at IS NULL AND consumed_at IS NULL)
            OR (status = 'Consumed' AND approved_at IS NOT NULL AND consumed_at IS NOT NULL)
        )
);

COMMENT ON TABLE nexusauth.consent_requests IS 'OAuth 授权同意交互请求，记录待处理、已批准、已拒绝和已消费的授权状态';
COMMENT ON COLUMN nexusauth.consent_requests.id IS '授权同意请求的唯一标识';
COMMENT ON COLUMN nexusauth.consent_requests.request_id_hash IS '授权请求标识的 Base64Url 哈希值';
COMMENT ON COLUMN nexusauth.consent_requests.user_id IS '发起授权同意请求的用户标识';
COMMENT ON COLUMN nexusauth.consent_requests.query IS '授权请求的原始查询参数或序列化内容';
COMMENT ON COLUMN nexusauth.consent_requests.status IS '请求状态：Pending、Approved、Denied 或 Consumed';
COMMENT ON COLUMN nexusauth.consent_requests.remember IS '是否记住本次授权决定';
COMMENT ON COLUMN nexusauth.consent_requests.created_at IS '请求创建时间';
COMMENT ON COLUMN nexusauth.consent_requests.expires_at IS '请求过期时间';
COMMENT ON COLUMN nexusauth.consent_requests.approved_at IS '请求批准时间';
COMMENT ON COLUMN nexusauth.consent_requests.consumed_at IS '请求消费时间';

-- Existing consent stores need the Denied terminal state as well. Replacing
-- both constraints keeps this upgrade file idempotent.
ALTER TABLE nexusauth.consent_requests
    DROP CONSTRAINT IF EXISTS ck_consent_requests_status;
ALTER TABLE nexusauth.consent_requests
    ADD CONSTRAINT ck_consent_requests_status
        CHECK (status IN ('Pending', 'Approved', 'Denied', 'Consumed'));
ALTER TABLE nexusauth.consent_requests
    DROP CONSTRAINT IF EXISTS ck_consent_requests_state_timestamps;
ALTER TABLE nexusauth.consent_requests
    ADD CONSTRAINT ck_consent_requests_state_timestamps
        CHECK (
            (status = 'Pending' AND approved_at IS NULL AND consumed_at IS NULL)
            OR (status = 'Approved' AND approved_at IS NOT NULL AND consumed_at IS NULL)
            OR (status = 'Denied' AND approved_at IS NULL AND consumed_at IS NULL)
            OR (status = 'Consumed' AND approved_at IS NOT NULL AND consumed_at IS NOT NULL)
        );

CREATE UNIQUE INDEX IF NOT EXISTS ix_consent_requests_request_id_hash
    ON nexusauth.consent_requests (request_id_hash);
CREATE INDEX IF NOT EXISTS ix_consent_requests_consume
    ON nexusauth.consent_requests (request_id_hash, user_id, status, expires_at);
CREATE INDEX IF NOT EXISTS ix_consent_requests_user_state
    ON nexusauth.consent_requests (user_id, status, expires_at);
CREATE INDEX IF NOT EXISTS ix_consent_requests_expires_at
    ON nexusauth.consent_requests (expires_at);

CREATE TABLE IF NOT EXISTS nexusauth.consent_grants (
    id                  uuid            NOT NULL,
    user_id             uuid            NOT NULL,
    client_id           varchar(128)    NOT NULL,
    scope_normalized    varchar(512)    NOT NULL,
    claims              text,
    claims_match_key    varchar(65)     NOT NULL,
    created_at          timestamptz     NOT NULL,
    CONSTRAINT pk_consent_grants PRIMARY KEY (id),
    CONSTRAINT ck_consent_grants_scope_not_empty
        CHECK (length(scope_normalized) > 0),
    CONSTRAINT ck_consent_grants_claims_match_key
        CHECK (claims_match_key = 'n' OR claims_match_key ~ '^v:[A-Za-z0-9_-]{43}$'),
    CONSTRAINT ck_consent_grants_claims_key_consistency
        CHECK (
            (claims IS NULL AND claims_match_key = 'n')
            OR (claims IS NOT NULL AND claims_match_key LIKE 'v:%')
        )
);

COMMENT ON TABLE nexusauth.consent_grants IS '用户对 OAuth 客户端和授权范围的持久化同意记录';
COMMENT ON COLUMN nexusauth.consent_grants.id IS '授权同意记录的唯一标识';
COMMENT ON COLUMN nexusauth.consent_grants.user_id IS '作出授权决定的用户标识';
COMMENT ON COLUMN nexusauth.consent_grants.client_id IS 'OAuth 客户端标识';
COMMENT ON COLUMN nexusauth.consent_grants.scope_normalized IS '规范化后的授权范围字符串';
COMMENT ON COLUMN nexusauth.consent_grants.claims IS '授权时确认的 OIDC Claims 内容';
COMMENT ON COLUMN nexusauth.consent_grants.claims_match_key IS '用于匹配 Claims 的版本键；无 Claims 时为 n';
COMMENT ON COLUMN nexusauth.consent_grants.created_at IS '授权同意记录创建时间';

CREATE UNIQUE INDEX IF NOT EXISTS ix_consent_grants_identity
    ON nexusauth.consent_grants
        (user_id, client_id, scope_normalized, claims_match_key);
CREATE INDEX IF NOT EXISTS ix_consent_grants_user_client
    ON nexusauth.consent_grants (user_id, client_id);

-- Consent grants are historical records and intentionally do not reference
-- nexusauth.users. Remove the constraint if an earlier deployment added it;
-- this preserves every existing grant, including rows without a current user.
ALTER TABLE IF EXISTS nexusauth.consent_grants
    DROP CONSTRAINT IF EXISTS fk_consent_grants_user;

COMMIT;
