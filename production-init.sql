-- ============================================================
-- NexusAuth production schema initialization
-- 说明：
-- 1) 本脚本不创建数据库，也不切换数据库：它只在“当前连接的数据库”中创建 nexusauth schema、表和索引。
--    必须先创建 nexusauth 数据库，再连接到该库执行本脚本；连到 postgres 库执行会把 schema 建在 postgres 库里。
-- 2) 本脚本定义当前最终 schema，不包含任何历史兼容 DDL。
-- 3) This script is the single source of truth for a fresh database.
-- 4) 本脚本不写入 demo 用户或初始管理员；初始管理员由 SSO BootstrapAdmin 配置创建。
-- 5) 本脚本在单个事务中执行；推荐使用 psql 并开启 ON_ERROR_STOP。
-- 6) 执行（与 docker/postgres-init.sh 一致）：
--    psql --username=postgres --dbname=postgres --command='CREATE DATABASE nexusauth'
--    psql --username=postgres --dbname=nexusauth --set=ON_ERROR_STOP=1 --file=production-init.sql
-- ============================================================

BEGIN;

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE SCHEMA IF NOT EXISTS nexusauth AUTHORIZATION CURRENT_USER;

SET search_path TO nexusauth;

-- ============================================================
-- users
-- ============================================================
CREATE TABLE nexusauth.users (
    id              uuid            NOT NULL,
    username        varchar(100)    NOT NULL,
    external_id     varchar(256),
    provisioned_by_credential_id uuid,
    password_hash   varchar(256)    NOT NULL,
    email           varchar(256),
    phone_number    varchar(20),
    nickname        varchar(100)    NOT NULL,
    given_name      varchar(100),
    family_name     varchar(100),
    middle_name     varchar(100),
    honorific_prefix varchar(50),
    honorific_suffix varchar(50),
    profile_url     varchar(2048),
    title           varchar(256),
    user_type       varchar(100),
    preferred_language varchar(35),
    locale          varchar(35),
    timezone        varchar(100),
    gender          smallint        NOT NULL DEFAULT 0,
    ethnicity       varchar(50),
    is_active       boolean         NOT NULL DEFAULT true,
    is_system_account boolean       NOT NULL DEFAULT false,
    failed_login_attempts integer   NOT NULL DEFAULT 0,
    locked_until    timestamptz,
    token_invalid_before timestamptz,
    created_at      timestamptz     NOT NULL,
    updated_at      timestamptz     NOT NULL,
    CONSTRAINT pk_users PRIMARY KEY (id)
);

CREATE UNIQUE INDEX ix_users_username ON nexusauth.users (username);
CREATE UNIQUE INDEX ix_users_external_id ON nexusauth.users (external_id)
    WHERE external_id IS NOT NULL AND provisioned_by_credential_id IS NULL;
CREATE UNIQUE INDEX ix_users_provisioned_by_credential_id_external_id
    ON nexusauth.users (provisioned_by_credential_id, external_id)
    WHERE provisioned_by_credential_id IS NOT NULL AND external_id IS NOT NULL;
CREATE INDEX ix_users_provisioned_by_credential_id
    ON nexusauth.users (provisioned_by_credential_id)
    WHERE provisioned_by_credential_id IS NOT NULL;
CREATE UNIQUE INDEX ix_users_email ON nexusauth.users (email) WHERE email IS NOT NULL;
CREATE UNIQUE INDEX ix_users_phone_number ON nexusauth.users (phone_number) WHERE phone_number IS NOT NULL;

-- ============================================================
-- user_credentials
-- ============================================================
CREATE TABLE nexusauth.user_credentials (
    id uuid NOT NULL,
    user_id uuid NOT NULL REFERENCES nexusauth.users(id) ON DELETE CASCADE,
    type varchar(32) NOT NULL,
    display_name varchar(128) NOT NULL,
    secret_protected text,
    pending_secret_protected text,
    pending_expires_at timestamptz,
    is_enabled boolean NOT NULL DEFAULT false,
    last_used_counter bigint,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    disabled_at timestamptz,
    CONSTRAINT pk_user_credentials PRIMARY KEY (id),
    CONSTRAINT ck_user_credentials_totp_state CHECK (
        (type <> 'totp') OR (is_enabled = false) OR (secret_protected IS NOT NULL)
    )
);

CREATE INDEX ix_user_credentials_user_type_enabled
    ON nexusauth.user_credentials (user_id, type, is_enabled);

-- ============================================================
-- user_external_identities
-- ============================================================
CREATE TABLE nexusauth.user_external_identities (
    id uuid NOT NULL,
    user_id uuid NOT NULL REFERENCES nexusauth.users(id) ON DELETE CASCADE,
    provider varchar(32) NOT NULL,
    issuer varchar(256) NOT NULL,
    subject varchar(256) NOT NULL,
    union_id varchar(256),
    created_at timestamptz NOT NULL,
    last_authenticated_at timestamptz NOT NULL,
    CONSTRAINT pk_user_external_identities PRIMARY KEY (id),
    CONSTRAINT ck_user_external_identities_authentication_after_creation
        CHECK (last_authenticated_at >= created_at)
);

COMMENT ON COLUMN nexusauth.user_external_identities.subject IS '第三方身份提供方签发的用户唯一标识，在同一 provider 和 issuer 下唯一；微信小程序对应 OpenID（issuer 为 AppID）。';

CREATE UNIQUE INDEX ux_user_external_identities_provider_issuer_subject
    ON nexusauth.user_external_identities (provider, issuer, subject);
CREATE INDEX ix_user_external_identities_provider_issuer_union_id
    ON nexusauth.user_external_identities (provider, issuer, union_id)
    WHERE union_id IS NOT NULL;
CREATE INDEX ix_user_external_identities_user_id
    ON nexusauth.user_external_identities (user_id);

-- ============================================================
-- sso_sessions
-- ============================================================
CREATE TABLE nexusauth.sso_sessions (
    id              uuid            NOT NULL,
    user_id         uuid            NOT NULL,
    created_at      timestamptz     NOT NULL,
    expires_at      timestamptz     NOT NULL,
    revoked_at      timestamptz,
    token_invalid_before timestamptz,
    CONSTRAINT pk_sso_sessions PRIMARY KEY (id),
    CONSTRAINT ck_sso_sessions_expiry_after_creation
        CHECK (expires_at > created_at)
);

CREATE INDEX ix_sso_sessions_active_user_expiry
    ON nexusauth.sso_sessions (user_id, expires_at DESC)
    WHERE revoked_at IS NULL;
-- Cleanup sweeps select expired or revoked sessions independently of the user.
CREATE INDEX ix_sso_sessions_expires_at
    ON nexusauth.sso_sessions (expires_at);
CREATE INDEX ix_sso_sessions_revoked_at
    ON nexusauth.sso_sessions (revoked_at);

-- One-time prompt=login and max_age reauthentication transactions.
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

CREATE UNIQUE INDEX IF NOT EXISTS ix_authorization_reauthentication_requests_request_id_hash
    ON nexusauth.authorization_reauthentication_requests (request_id_hash);
CREATE INDEX IF NOT EXISTS ix_authorization_reauthentication_requests_consume
    ON nexusauth.authorization_reauthentication_requests
        (request_id_hash, authorization_request_hash, user_id, session_id, consumed_at, expires_at);
CREATE INDEX IF NOT EXISTS ix_authorization_reauthentication_requests_expires_at
    ON nexusauth.authorization_reauthentication_requests (expires_at);

-- ============================================================
-- login_audit_logs
-- ============================================================
CREATE TABLE nexusauth.login_audit_logs (
    id              uuid            NOT NULL,
    user_id         uuid,
    username        varchar(100)    NOT NULL,
    client_id       varchar(128),
    is_successful   boolean         NOT NULL,
    failure_reason  varchar(64),
    ip_address      varchar(45),
    user_agent      varchar(1024),
    occurred_at     timestamptz     NOT NULL,
    CONSTRAINT pk_login_audit_logs PRIMARY KEY (id),
    CONSTRAINT ck_login_audit_logs_failure_reason
        CHECK ((is_successful AND failure_reason IS NULL) OR (NOT is_successful AND failure_reason IS NOT NULL))
);

CREATE INDEX ix_login_audit_logs_occurred_at
    ON nexusauth.login_audit_logs (occurred_at DESC);
CREATE INDEX ix_login_audit_logs_user_occurred_at
    ON nexusauth.login_audit_logs (user_id, occurred_at DESC);
CREATE INDEX ix_login_audit_logs_client_occurred_at
    ON nexusauth.login_audit_logs (client_id, occurred_at DESC);

-- ============================================================
-- oauth_clients
-- ============================================================
CREATE TABLE nexusauth.oauth_clients (
    id                          uuid            NOT NULL,
    client_id                   varchar(128)    NOT NULL,
    token_endpoint_auth_method  varchar(64)     NOT NULL DEFAULT 'client_secret_basic',
    jwks                        text,
    jwks_uri                    varchar(2048),
    client_name                 varchar(256)    NOT NULL,
    description                 text,
    redirect_uris               jsonb           NOT NULL,
    post_logout_redirect_uris   jsonb           NOT NULL,
    allowed_scopes              jsonb           NOT NULL,
    allowed_grant_types         jsonb           NOT NULL,
    require_pkce                boolean         NOT NULL DEFAULT true,
    require_consent             boolean         NOT NULL DEFAULT false,
    is_active                   boolean         NOT NULL DEFAULT true,
    is_system_managed           boolean         NOT NULL DEFAULT false,
    created_at                  timestamptz     NOT NULL,
    access_tokens_invalid_before timestamptz,
    CONSTRAINT pk_oauth_clients PRIMARY KEY (id)
);

CREATE UNIQUE INDEX ix_oauth_clients_client_id ON nexusauth.oauth_clients (client_id);

-- ============================================================
-- oauth_client_secrets
-- 说明：
-- 1) shared_secret 的 value 为 BCrypt 哈希。
-- 2) plain_value 仅用于需要原始密钥材料的 client_secret_jwt 场景。
-- ============================================================
CREATE TABLE nexusauth.oauth_client_secrets (
    id              uuid            NOT NULL,
    client_id       uuid            NOT NULL,
    type            varchar(32)     NOT NULL,
    value           text            NOT NULL,
    plain_value     text,
    description     text,
    is_active       boolean         NOT NULL DEFAULT true,
    created_at      timestamptz     NOT NULL,
    CONSTRAINT pk_oauth_client_secrets PRIMARY KEY (id),
    CONSTRAINT fk_oauth_client_secrets_client
        FOREIGN KEY (client_id) REFERENCES nexusauth.oauth_clients (id) ON DELETE CASCADE
);

CREATE INDEX ix_oauth_client_secrets_client_id ON nexusauth.oauth_client_secrets (client_id);
CREATE INDEX ix_oauth_client_secrets_client_id_type ON nexusauth.oauth_client_secrets (client_id, type);

-- ============================================================
-- api_resources
-- ============================================================
CREATE TABLE nexusauth.api_resources (
    id              uuid            NOT NULL,
    name            varchar(128)    NOT NULL,
    display_name    varchar(256)    NOT NULL,
    audience        varchar(256)    NOT NULL,
    description     text,
    is_active       boolean         NOT NULL DEFAULT true,
    is_system_managed boolean       NOT NULL DEFAULT false,
    created_at      timestamptz     NOT NULL,
    access_tokens_invalid_before timestamptz,
    CONSTRAINT pk_api_resources PRIMARY KEY (id)
);

CREATE UNIQUE INDEX ix_api_resources_name ON nexusauth.api_resources (name);
CREATE UNIQUE INDEX ix_api_resources_audience ON nexusauth.api_resources (audience);

-- ============================================================
-- client_api_resources
-- ============================================================
CREATE TABLE nexusauth.client_api_resources (
    client_id       uuid    NOT NULL,
    api_resource_id uuid    NOT NULL,
    CONSTRAINT pk_client_api_resources PRIMARY KEY (client_id, api_resource_id),
    CONSTRAINT fk_client_api_resources_client
        FOREIGN KEY (client_id) REFERENCES nexusauth.oauth_clients (id) ON DELETE CASCADE,
    CONSTRAINT fk_client_api_resources_api_resource
        FOREIGN KEY (api_resource_id) REFERENCES nexusauth.api_resources (id) ON DELETE CASCADE
);

CREATE INDEX ix_client_api_resources_client_id ON nexusauth.client_api_resources (client_id);
CREATE INDEX ix_client_api_resources_api_resource_id ON nexusauth.client_api_resources (api_resource_id);

-- ============================================================
-- authorization_codes
-- ============================================================
CREATE TABLE nexusauth.authorization_codes (
    id                      uuid            NOT NULL,
    -- SHA-256(raw code), encoded as unpadded Base64Url (43 characters).
    code_hash               varchar(43)     NOT NULL,
    client_id               varchar(128)    NOT NULL,
    user_id                 uuid            NOT NULL,
    redirect_uri            varchar(2048)   NOT NULL,
    scope                   varchar(512)    NOT NULL,
    code_challenge          varchar(256),
    code_challenge_method   varchar(10),
    nonce                   varchar(256),
    claims_json             text,
    authenticated_at        timestamptz,
    acr                     varchar(128),
    amr                     varchar(256),
    is_used                 boolean         NOT NULL DEFAULT false,
    expires_at              timestamptz     NOT NULL,
    created_at              timestamptz     NOT NULL,
    CONSTRAINT pk_authorization_codes PRIMARY KEY (id),
    CONSTRAINT ck_authorization_codes_code_hash_base64url
        CHECK (code_hash ~ '^[A-Za-z0-9_-]{43}$'),
    CONSTRAINT fk_authorization_codes_client
        FOREIGN KEY (client_id) REFERENCES nexusauth.oauth_clients (client_id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX ix_authorization_codes_code_hash ON nexusauth.authorization_codes (code_hash);
CREATE INDEX ix_authorization_codes_consume
    ON nexusauth.authorization_codes (code_hash, client_id, is_used, expires_at);
CREATE INDEX ix_authorization_codes_expires_at ON nexusauth.authorization_codes (expires_at);
CREATE INDEX ix_authorization_codes_client_id ON nexusauth.authorization_codes (client_id);
CREATE INDEX ix_authorization_codes_user_id ON nexusauth.authorization_codes (user_id);
-- ============================================================
-- refresh_tokens
-- ============================================================
CREATE TABLE nexusauth.refresh_tokens (
    id          uuid            NOT NULL,
    -- SHA-256(raw token), encoded as unpadded Base64Url (43 characters).
    token_hash  varchar(43)     NOT NULL,
    client_id   varchar(128)    NOT NULL,
    user_id     uuid            NOT NULL,
    scope       varchar(512)    NOT NULL,
    claims_json text,
    is_revoked  boolean         NOT NULL DEFAULT false,
    expires_at  timestamptz     NOT NULL,
    created_at  timestamptz     NOT NULL,
    CONSTRAINT pk_refresh_tokens PRIMARY KEY (id),
    CONSTRAINT ck_refresh_tokens_token_hash_base64url
        CHECK (token_hash ~ '^[A-Za-z0-9_-]{43}$'),
    CONSTRAINT fk_refresh_tokens_client
        FOREIGN KEY (client_id) REFERENCES nexusauth.oauth_clients (client_id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX ix_refresh_tokens_token_hash ON nexusauth.refresh_tokens (token_hash);
CREATE INDEX ix_refresh_tokens_rotate
    ON nexusauth.refresh_tokens (token_hash, client_id, is_revoked, expires_at);
CREATE INDEX ix_refresh_tokens_expires_at ON nexusauth.refresh_tokens (expires_at);
CREATE INDEX ix_refresh_tokens_client_id ON nexusauth.refresh_tokens (client_id);
CREATE INDEX ix_refresh_tokens_user_id ON nexusauth.refresh_tokens (user_id);
-- ============================================================
-- device_authorizations
-- ============================================================
CREATE TABLE nexusauth.device_authorizations (
    id                          uuid            NOT NULL,
    -- SHA-256(raw device code), encoded as unpadded Base64Url (43 characters).
    device_code_hash            varchar(43)     NOT NULL,
    user_code                   varchar(32)     NOT NULL,
    user_code_normalized        varchar(32)     NOT NULL,
    client_id                   varchar(128)    NOT NULL,
    scope                       varchar(512)    NOT NULL,
    user_id                     uuid,
    status                      varchar(32)     NOT NULL,
    polling_interval_seconds    integer         NOT NULL,
    expires_at                  timestamptz     NOT NULL,
    created_at                  timestamptz     NOT NULL,
    authorized_at               timestamptz,
    last_polled_at              timestamptz,
    CONSTRAINT pk_device_authorizations PRIMARY KEY (id),
    CONSTRAINT ck_device_authorizations_device_code_hash_base64url
        CHECK (device_code_hash ~ '^[A-Za-z0-9_-]{43}$')
);

CREATE UNIQUE INDEX ix_device_authorizations_device_code_hash ON nexusauth.device_authorizations (device_code_hash);
CREATE UNIQUE INDEX ix_device_authorizations_user_code_normalized ON nexusauth.device_authorizations (user_code_normalized);
CREATE INDEX ix_device_authorizations_client_id ON nexusauth.device_authorizations (client_id);
CREATE INDEX ix_device_authorizations_user_id ON nexusauth.device_authorizations (user_id);
CREATE INDEX ix_device_authorizations_poll
    ON nexusauth.device_authorizations (device_code_hash, client_id, status, expires_at);
CREATE INDEX ix_device_authorizations_expires_at ON nexusauth.device_authorizations (expires_at);
-- ============================================================
-- token_blacklist_entries
-- ============================================================
CREATE TABLE nexusauth.token_blacklist_entries (
    id          uuid            NOT NULL,
    jti         varchar(128)    NOT NULL,
    token_type  varchar(32)     NOT NULL,
    subject     varchar(128),
    expires_at  timestamptz     NOT NULL,
    revoked_at  timestamptz     NOT NULL,
    CONSTRAINT pk_token_blacklist_entries PRIMARY KEY (id)
);

CREATE UNIQUE INDEX ix_token_blacklist_entries_jti ON nexusauth.token_blacklist_entries (jti);
CREATE INDEX ix_token_blacklist_entries_expires_at ON nexusauth.token_blacklist_entries (expires_at);

-- ============================================================
-- scim_service_principal_credentials
-- ============================================================
CREATE TABLE nexusauth.scim_service_principal_credentials (
    id          uuid            NOT NULL,
    name        varchar(128)    NOT NULL,
    -- SHA-256(raw bearer token), encoded as unpadded Base64Url.
    token_hash  varchar(43)     NOT NULL,
    scopes      jsonb           NOT NULL DEFAULT '[]'::jsonb,
    is_active   boolean         NOT NULL DEFAULT true,
    expires_at  timestamptz,
    last_used_at timestamptz,
    created_at  timestamptz     NOT NULL,
    revoked_at  timestamptz,
    CONSTRAINT pk_scim_service_principal_credentials PRIMARY KEY (id),
    CONSTRAINT ck_scim_service_principal_credentials_token_hash_base64url
        CHECK (token_hash ~ '^[A-Za-z0-9_-]{43}$')
);

CREATE UNIQUE INDEX ix_scim_service_principal_credentials_name
    ON nexusauth.scim_service_principal_credentials (name);
CREATE UNIQUE INDEX ix_scim_service_principal_credentials_token_hash
    ON nexusauth.scim_service_principal_credentials (token_hash);

ALTER TABLE nexusauth.users ADD CONSTRAINT fk_users_provisioned_by_credential
    FOREIGN KEY (provisioned_by_credential_id) REFERENCES nexusauth.scim_service_principal_credentials (id)
    ON DELETE SET NULL;
COMMENT ON COLUMN nexusauth.users.provisioned_by_credential_id IS
    'SCIM credential that provisioned and owns this user. NULL users are outside every SCIM credential scope.';

-- ============================================================
-- open_api_credentials
-- Machine bearer credentials for the read-only Open API. The raw token is
-- shown once at creation; only SHA-256(raw token), Base64Url encoded, remains.
-- target_type intentionally keeps application and service-resource consumers
-- separate so a credential cannot read both directory surfaces.
-- ============================================================
CREATE TABLE nexusauth.open_api_credentials (
    id           uuid         NOT NULL,
    name         varchar(128) NOT NULL,
    token_hash   varchar(43)  NOT NULL,
    target_type  varchar(32)  NOT NULL,
    scopes       jsonb        NOT NULL DEFAULT '[]'::jsonb,
    is_active    boolean      NOT NULL DEFAULT true,
    expires_at   timestamptz,
    last_used_at timestamptz,
    created_at   timestamptz  NOT NULL,
    revoked_at   timestamptz,
    CONSTRAINT pk_open_api_credentials PRIMARY KEY (id),
    CONSTRAINT ck_open_api_credentials_target_type
        CHECK (target_type IN ('application', 'service_resource')),
    CONSTRAINT ck_open_api_credentials_token_hash_base64url
        CHECK (token_hash ~ '^[A-Za-z0-9_-]{43}$')
);

CREATE UNIQUE INDEX ix_open_api_credentials_name
    ON nexusauth.open_api_credentials (name);
CREATE UNIQUE INDEX ix_open_api_credentials_token_hash
    ON nexusauth.open_api_credentials (token_hash);

-- ============================================================
-- webauthn_credentials
-- Passkey 私钥始终保留在认证器中；服务端只保存凭据 ID、公钥和防克隆计数器。
-- ============================================================
CREATE TABLE nexusauth.webauthn_credentials (
    id                  uuid         NOT NULL,
    user_id             uuid         NOT NULL REFERENCES nexusauth.users(id) ON DELETE CASCADE,
    credential_id       bytea        NOT NULL,
    public_key_cose     bytea        NOT NULL,
    signature_counter   bigint       NOT NULL DEFAULT 0,
    aaguid              uuid         NOT NULL,
    transports          jsonb        NOT NULL DEFAULT '[]'::jsonb,
    is_backup_eligible  boolean      NOT NULL,
    is_backed_up        boolean      NOT NULL,
    display_name        varchar(128) NOT NULL,
    created_at          timestamptz  NOT NULL,
    last_used_at        timestamptz,
    disabled_at         timestamptz,
    CONSTRAINT pk_webauthn_credentials PRIMARY KEY (id),
    CONSTRAINT ux_webauthn_credentials_credential_id UNIQUE (credential_id)
);

CREATE INDEX ix_webauthn_credentials_user_enabled
    ON nexusauth.webauthn_credentials (user_id, disabled_at);

-- ============================================================
-- webauthn_challenges
-- 注册和认证过程中的短期一次性状态，只保存 flow token 的 SHA-256 哈希。
-- ============================================================
CREATE TABLE nexusauth.webauthn_challenges (
    id           uuid        NOT NULL,
    token_hash   varchar(64) NOT NULL,
    purpose      varchar(32) NOT NULL,
    user_id      uuid REFERENCES nexusauth.users(id) ON DELETE CASCADE,
    options_json jsonb       NOT NULL,
    return_url   text,
    remember_me  boolean     NOT NULL DEFAULT false,
    expires_at   timestamptz NOT NULL,
    consumed_at  timestamptz,
    created_at   timestamptz NOT NULL,
    CONSTRAINT pk_webauthn_challenges PRIMARY KEY (id),
    CONSTRAINT ux_webauthn_challenges_token_hash UNIQUE (token_hash),
    CONSTRAINT ck_webauthn_challenges_purpose
        CHECK (purpose IN ('registration', 'authentication'))
);

CREATE INDEX ix_webauthn_challenges_purpose_expiry
    ON nexusauth.webauthn_challenges (purpose, expires_at);
CREATE INDEX ix_webauthn_challenges_expires_at
    ON nexusauth.webauthn_challenges (expires_at);

-- Consent interaction state and remembered grants.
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

CREATE UNIQUE INDEX IF NOT EXISTS ix_consent_grants_identity
    ON nexusauth.consent_grants
        (user_id, client_id, scope_normalized, claims_match_key);
CREATE INDEX IF NOT EXISTS ix_consent_grants_user_client
    ON nexusauth.consent_grants (user_id, client_id);

-- MFA recovery and administrator reset audit.

CREATE TABLE IF NOT EXISTS nexusauth.user_recovery_codes (
    id          uuid         NOT NULL,
    user_id     uuid         NOT NULL REFERENCES nexusauth.users(id) ON DELETE CASCADE,
    code_hash   varchar(64)  NOT NULL,
    created_at  timestamptz  NOT NULL,
    used_at     timestamptz,
    CONSTRAINT pk_user_recovery_codes PRIMARY KEY (id),
    CONSTRAINT ck_user_recovery_codes_hash_hex
        CHECK (code_hash ~ '^[A-Fa-f0-9]{64}$')
);

CREATE UNIQUE INDEX IF NOT EXISTS ux_user_recovery_codes_user_hash
    ON nexusauth.user_recovery_codes (user_id, code_hash);
CREATE INDEX IF NOT EXISTS ix_user_recovery_codes_user_used
    ON nexusauth.user_recovery_codes (user_id, used_at);

CREATE TABLE IF NOT EXISTS nexusauth.second_factor_recovery_audits (
    id          uuid         NOT NULL,
    actor_id    uuid         NOT NULL,
    user_id     uuid         NOT NULL,
    reason      varchar(500) NOT NULL,
    occurred_at timestamptz  NOT NULL,
    CONSTRAINT pk_second_factor_recovery_audits PRIMARY KEY (id)
);

CREATE INDEX IF NOT EXISTS ix_second_factor_recovery_audits_user_id
    ON nexusauth.second_factor_recovery_audits (user_id);
CREATE INDEX IF NOT EXISTS ix_second_factor_recovery_audits_occurred_at
    ON nexusauth.second_factor_recovery_audits (occurred_at);

-- ============================================================
-- email_verification_challenges
-- Only a random salt and SHA-256 code hash are persisted.
-- ============================================================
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

CREATE TABLE IF NOT EXISTS nexusauth.email_verification_events (
    email_hash bytea NOT NULL,
    is_failure boolean NOT NULL,
    occurred_at timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_email_verification_events_budget
    ON nexusauth.email_verification_events (email_hash, is_failure, occurred_at);
CREATE INDEX IF NOT EXISTS ix_email_verification_events_cleanup
    ON nexusauth.email_verification_events (occurred_at);

-- Administrative audit metadata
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
    changes         varchar(2048)   NOT NULL DEFAULT '',
    CONSTRAINT pk_administrative_audit_logs PRIMARY KEY (id),
    CONSTRAINT ck_administrative_audit_logs_outcome
        CHECK (audit_outcome IN ('Succeeded', 'Denied', 'Failed', 'Faulted')),
    CONSTRAINT ck_administrative_audit_logs_authentication
        CHECK (authentication IN ('Bearer', 'Cookie', 'Anonymous', 'Unknown', 'SCIM')),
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
