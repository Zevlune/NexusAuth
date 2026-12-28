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

COMMENT ON SCHEMA nexusauth IS 'NexusAuth 身份认证与授权数据模式，保存用户、客户端、令牌、会话、凭据和审计数据。';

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

COMMENT ON TABLE nexusauth.users IS '用户账户表，保存登录凭据、账号状态和用户资料。';
COMMENT ON COLUMN nexusauth.users.id IS '用户唯一标识。';
COMMENT ON COLUMN nexusauth.users.username IS '登录用户名，全局唯一。';
COMMENT ON COLUMN nexusauth.users.external_id IS '外部系统分配的用户标识，SCIM 场景对应 externalId。';
COMMENT ON COLUMN nexusauth.users.provisioned_by_credential_id IS '创建并拥有该用户的 SCIM 服务主体凭据 ID；为空表示该用户不受任何 SCIM 凭据的供应范围管理。';
COMMENT ON COLUMN nexusauth.users.password_hash IS 'BCrypt 哈希后的用户登录密码。';
COMMENT ON COLUMN nexusauth.users.email IS '用户电子邮箱地址，小写规范化存储，非空时唯一。';
COMMENT ON COLUMN nexusauth.users.phone_number IS '用户手机号码，非空时唯一。';
COMMENT ON COLUMN nexusauth.users.nickname IS '用户昵称。';
COMMENT ON COLUMN nexusauth.users.given_name IS '用户名字。';
COMMENT ON COLUMN nexusauth.users.family_name IS '用户姓氏。';
COMMENT ON COLUMN nexusauth.users.middle_name IS '用户中间名。';
COMMENT ON COLUMN nexusauth.users.honorific_prefix IS '用户称谓前缀。';
COMMENT ON COLUMN nexusauth.users.honorific_suffix IS '用户称谓后缀。';
COMMENT ON COLUMN nexusauth.users.profile_url IS '用户资料页地址。';
COMMENT ON COLUMN nexusauth.users.title IS '用户职务或头衔。';
COMMENT ON COLUMN nexusauth.users.user_type IS '用户类型标识。';
COMMENT ON COLUMN nexusauth.users.preferred_language IS '用户首选语言。';
COMMENT ON COLUMN nexusauth.users.locale IS '用户区域设置。';
COMMENT ON COLUMN nexusauth.users.timezone IS '用户时区。';
COMMENT ON COLUMN nexusauth.users.gender IS '用户性别代码：0 表示未知，1 表示男，2 表示女。';
COMMENT ON COLUMN nexusauth.users.ethnicity IS '用户族群或民族信息。';
COMMENT ON COLUMN nexusauth.users.is_active IS '用户账户是否启用。';
COMMENT ON COLUMN nexusauth.users.is_system_account IS '是否为不可修改的系统账户。';
COMMENT ON COLUMN nexusauth.users.failed_login_attempts IS '当前连续登录失败次数。';
COMMENT ON COLUMN nexusauth.users.locked_until IS '账户临时锁定截止时间，为空或早于当前时间表示未锁定。';
COMMENT ON COLUMN nexusauth.users.token_invalid_before IS '用户令牌失效截止时间，签发时间不晚于该时刻的用户令牌视为无效。';
COMMENT ON COLUMN nexusauth.users.created_at IS '用户创建时间。';
COMMENT ON COLUMN nexusauth.users.updated_at IS '用户最后更新时间。';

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

COMMENT ON TABLE nexusauth.user_credentials IS '用户多因素认证凭据表，保存用户拥有的 TOTP 等认证器配置。';
COMMENT ON COLUMN nexusauth.user_credentials.id IS '认证凭据唯一标识。';
COMMENT ON COLUMN nexusauth.user_credentials.user_id IS '凭据所属用户 ID。';
COMMENT ON COLUMN nexusauth.user_credentials.type IS '认证凭据类型，例如 totp。';
COMMENT ON COLUMN nexusauth.user_credentials.display_name IS '认证凭据显示名称。';
COMMENT ON COLUMN nexusauth.user_credentials.secret_protected IS '已启用认证凭据的受保护密钥材料。';
COMMENT ON COLUMN nexusauth.user_credentials.pending_secret_protected IS '待确认认证凭据的受保护密钥材料。';
COMMENT ON COLUMN nexusauth.user_credentials.pending_expires_at IS '待确认认证凭据的过期时间。';
COMMENT ON COLUMN nexusauth.user_credentials.is_enabled IS '认证凭据是否已启用。';
COMMENT ON COLUMN nexusauth.user_credentials.last_used_counter IS '最近一次通过验证的 TOTP 计数器，用于防止重放。';
COMMENT ON COLUMN nexusauth.user_credentials.created_at IS '认证凭据创建时间。';
COMMENT ON COLUMN nexusauth.user_credentials.updated_at IS '认证凭据最后更新时间。';
COMMENT ON COLUMN nexusauth.user_credentials.disabled_at IS '认证凭据停用时间，为空表示未停用。';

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

COMMENT ON TABLE nexusauth.user_external_identities IS '用户外部身份绑定表，记录第三方身份提供方签发的身份标识。';
COMMENT ON COLUMN nexusauth.user_external_identities.id IS '外部身份绑定唯一标识。';
COMMENT ON COLUMN nexusauth.user_external_identities.user_id IS '绑定到的本地用户 ID。';
COMMENT ON COLUMN nexusauth.user_external_identities.provider IS '外部身份提供方名称或类型。';
COMMENT ON COLUMN nexusauth.user_external_identities.issuer IS '外部身份提供方签发标识，例如 OIDC issuer 或微信小程序 AppID。';
COMMENT ON COLUMN nexusauth.user_external_identities.subject IS '第三方身份提供方签发的用户唯一标识，在同一 provider 和 issuer 下唯一；微信小程序对应 OpenID（issuer 为 AppID）。';
COMMENT ON COLUMN nexusauth.user_external_identities.union_id IS '微信开放平台 UnionID，用于关联同一用户在不同应用中的身份。';
COMMENT ON COLUMN nexusauth.user_external_identities.created_at IS '外部身份绑定创建时间。';
COMMENT ON COLUMN nexusauth.user_external_identities.last_authenticated_at IS '最近一次通过该外部身份完成认证的时间。';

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

COMMENT ON TABLE nexusauth.sso_sessions IS '浏览器单点登录会话表，用于服务端校验和维护用户会话状态。';
COMMENT ON COLUMN nexusauth.sso_sessions.id IS '单点登录会话唯一标识。';
COMMENT ON COLUMN nexusauth.sso_sessions.user_id IS '会话所属用户 ID。';
COMMENT ON COLUMN nexusauth.sso_sessions.created_at IS '会话创建时间。';
COMMENT ON COLUMN nexusauth.sso_sessions.expires_at IS '会话过期时间。';
COMMENT ON COLUMN nexusauth.sso_sessions.revoked_at IS '会话撤销时间，为空表示未撤销。';
COMMENT ON COLUMN nexusauth.sso_sessions.token_invalid_before IS '创建会话时记录的用户令牌失效截止时间，用于检测会话期间发生的令牌撤销。';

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

COMMENT ON TABLE nexusauth.authorization_reauthentication_requests IS 'OAuth/OIDC 授权重新认证请求表，保存 prompt=login 或 max_age 触发的一次性重新认证事务。';
COMMENT ON COLUMN nexusauth.authorization_reauthentication_requests.id IS '重新认证请求唯一标识。';
COMMENT ON COLUMN nexusauth.authorization_reauthentication_requests.request_id_hash IS '随机请求标识的 SHA-256 哈希，以无填充 Base64Url 编码。';
COMMENT ON COLUMN nexusauth.authorization_reauthentication_requests.browser_binding_hash IS '浏览器绑定令牌的 SHA-256 哈希，以无填充 Base64Url 编码。';
COMMENT ON COLUMN nexusauth.authorization_reauthentication_requests.authorization_request_hash IS '原始授权请求的 SHA-256 哈希，以无填充 Base64Url 编码。';
COMMENT ON COLUMN nexusauth.authorization_reauthentication_requests.authenticated_after IS '保留的认证时间阈值字段，用于兼容迁移；授权判断使用 created_at 和服务端会话时间。';
COMMENT ON COLUMN nexusauth.authorization_reauthentication_requests.user_id IS '完成重新认证并绑定到的用户 ID。';
COMMENT ON COLUMN nexusauth.authorization_reauthentication_requests.session_id IS '完成重新认证并绑定到的单点登录会话 ID。';
COMMENT ON COLUMN nexusauth.authorization_reauthentication_requests.created_at IS '重新认证请求创建时间。';
COMMENT ON COLUMN nexusauth.authorization_reauthentication_requests.expires_at IS '重新认证请求过期时间。';
COMMENT ON COLUMN nexusauth.authorization_reauthentication_requests.bound_at IS '重新认证请求绑定用户与会话的时间。';
COMMENT ON COLUMN nexusauth.authorization_reauthentication_requests.consumed_at IS '重新认证请求被消费的时间。';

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

COMMENT ON TABLE nexusauth.login_audit_logs IS '交互式用户名和密码登录审计日志表，记录每次登录尝试的结果与上下文。';
COMMENT ON COLUMN nexusauth.login_audit_logs.id IS '登录审计记录唯一标识。';
COMMENT ON COLUMN nexusauth.login_audit_logs.user_id IS '登录成功或已识别用户对应的用户 ID。';
COMMENT ON COLUMN nexusauth.login_audit_logs.username IS '登录尝试使用的用户名。';
COMMENT ON COLUMN nexusauth.login_audit_logs.client_id IS '发起登录的 OAuth 客户端标识。';
COMMENT ON COLUMN nexusauth.login_audit_logs.is_successful IS '登录尝试是否成功。';
COMMENT ON COLUMN nexusauth.login_audit_logs.failure_reason IS '登录失败原因，成功时为空。';
COMMENT ON COLUMN nexusauth.login_audit_logs.ip_address IS '发起登录请求的客户端 IP 地址。';
COMMENT ON COLUMN nexusauth.login_audit_logs.user_agent IS '发起登录请求的客户端 User-Agent。';
COMMENT ON COLUMN nexusauth.login_audit_logs.occurred_at IS '登录尝试发生时间。';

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

COMMENT ON TABLE nexusauth.oauth_clients IS 'OAuth/OIDC 客户端注册表，保存客户端认证方式、重定向地址、授权范围和启用状态。';
COMMENT ON COLUMN nexusauth.oauth_clients.id IS 'OAuth 客户端记录唯一标识。';
COMMENT ON COLUMN nexusauth.oauth_clients.client_id IS 'OAuth 客户端标识，对外唯一。';
COMMENT ON COLUMN nexusauth.oauth_clients.token_endpoint_auth_method IS '令牌端点的客户端认证方式。';
COMMENT ON COLUMN nexusauth.oauth_clients.jwks IS '客户端内联 JSON Web Key Set 文档。';
COMMENT ON COLUMN nexusauth.oauth_clients.jwks_uri IS '客户端 JSON Web Key Set 文档地址。';
COMMENT ON COLUMN nexusauth.oauth_clients.client_name IS '客户端显示名称。';
COMMENT ON COLUMN nexusauth.oauth_clients.description IS '客户端说明。';
COMMENT ON COLUMN nexusauth.oauth_clients.redirect_uris IS '允许的授权回调地址列表，JSON 数组格式。';
COMMENT ON COLUMN nexusauth.oauth_clients.post_logout_redirect_uris IS '允许的登出后重定向地址列表，JSON 数组格式。';
COMMENT ON COLUMN nexusauth.oauth_clients.allowed_scopes IS '客户端允许申请的授权范围列表，JSON 数组格式。';
COMMENT ON COLUMN nexusauth.oauth_clients.allowed_grant_types IS '客户端允许使用的授权类型列表，JSON 数组格式。';
COMMENT ON COLUMN nexusauth.oauth_clients.require_pkce IS '是否强制使用 PKCE。';
COMMENT ON COLUMN nexusauth.oauth_clients.require_consent IS '是否要求用户显式同意授权。';
COMMENT ON COLUMN nexusauth.oauth_clients.is_active IS '客户端是否启用。';
COMMENT ON COLUMN nexusauth.oauth_clients.is_system_managed IS '是否为由系统管理的客户端。';
COMMENT ON COLUMN nexusauth.oauth_clients.created_at IS '客户端创建时间。';
COMMENT ON COLUMN nexusauth.oauth_clients.access_tokens_invalid_before IS '访问令牌失效截止时间，签发时间不晚于该时刻的访问令牌视为无效；重新启用不回退该值。';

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

COMMENT ON TABLE nexusauth.oauth_client_secrets IS 'OAuth 客户端密钥表，保存客户端认证所需的密钥哈希及必要的原始密钥材料。';
COMMENT ON COLUMN nexusauth.oauth_client_secrets.id IS '客户端密钥记录唯一标识。';
COMMENT ON COLUMN nexusauth.oauth_client_secrets.client_id IS '所属 OAuth 客户端记录 ID。';
COMMENT ON COLUMN nexusauth.oauth_client_secrets.type IS '客户端密钥类型，例如 shared_secret。';
COMMENT ON COLUMN nexusauth.oauth_client_secrets.value IS '客户端密钥的哈希值；共享密钥使用 BCrypt 哈希。';
COMMENT ON COLUMN nexusauth.oauth_client_secrets.plain_value IS '仅用于 client_secret_jwt 等需要原始密钥材料场景的明文密钥。';
COMMENT ON COLUMN nexusauth.oauth_client_secrets.description IS '客户端密钥说明。';
COMMENT ON COLUMN nexusauth.oauth_client_secrets.is_active IS '客户端密钥是否启用。';
COMMENT ON COLUMN nexusauth.oauth_client_secrets.created_at IS '客户端密钥创建时间。';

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

COMMENT ON TABLE nexusauth.api_resources IS 'API 资源表，定义受保护 API 的 audience、启用状态和访问令牌失效边界。';
COMMENT ON COLUMN nexusauth.api_resources.id IS 'API 资源唯一标识。';
COMMENT ON COLUMN nexusauth.api_resources.name IS 'API 资源名称，全局唯一。';
COMMENT ON COLUMN nexusauth.api_resources.display_name IS 'API 资源显示名称。';
COMMENT ON COLUMN nexusauth.api_resources.audience IS '访问令牌中标识该 API 资源的 audience，全局唯一。';
COMMENT ON COLUMN nexusauth.api_resources.description IS 'API 资源说明。';
COMMENT ON COLUMN nexusauth.api_resources.is_active IS 'API 资源是否启用。';
COMMENT ON COLUMN nexusauth.api_resources.is_system_managed IS '是否为由系统管理的 API 资源。';
COMMENT ON COLUMN nexusauth.api_resources.created_at IS 'API 资源创建时间。';
COMMENT ON COLUMN nexusauth.api_resources.access_tokens_invalid_before IS '访问令牌失效截止时间，签发时间不晚于该时刻的访问令牌视为无效；重新启用不回退该值。';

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

COMMENT ON TABLE nexusauth.client_api_resources IS 'OAuth 客户端与 API 资源关联表，控制客户端可访问的 API 资源。';
COMMENT ON COLUMN nexusauth.client_api_resources.client_id IS '关联的 OAuth 客户端记录 ID。';
COMMENT ON COLUMN nexusauth.client_api_resources.api_resource_id IS '关联的 API 资源 ID。';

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

COMMENT ON TABLE nexusauth.authorization_codes IS 'OAuth 授权码表，保存一次性授权码的哈希、授权上下文和使用状态。';
COMMENT ON COLUMN nexusauth.authorization_codes.id IS '授权码记录唯一标识。';
COMMENT ON COLUMN nexusauth.authorization_codes.code_hash IS '一次性授权码的 SHA-256 哈希，以无填充 Base64Url 编码。';
COMMENT ON COLUMN nexusauth.authorization_codes.client_id IS '授权码所属 OAuth 客户端标识。';
COMMENT ON COLUMN nexusauth.authorization_codes.user_id IS '授权码对应的用户 ID。';
COMMENT ON COLUMN nexusauth.authorization_codes.redirect_uri IS '授权请求中使用的回调地址。';
COMMENT ON COLUMN nexusauth.authorization_codes.scope IS '授权码允许的授权范围，以空格分隔。';
COMMENT ON COLUMN nexusauth.authorization_codes.code_challenge IS 'PKCE 挑战值。';
COMMENT ON COLUMN nexusauth.authorization_codes.code_challenge_method IS 'PKCE 挑战算法，例如 S256。';
COMMENT ON COLUMN nexusauth.authorization_codes.nonce IS 'OIDC 请求中的 nonce 值。';
COMMENT ON COLUMN nexusauth.authorization_codes.claims_json IS 'OIDC claims 请求参数，JSON 格式。';
COMMENT ON COLUMN nexusauth.authorization_codes.authenticated_at IS '用户完成认证的时间。';
COMMENT ON COLUMN nexusauth.authorization_codes.acr IS '认证上下文类引用，表示本次认证的认证强度。';
COMMENT ON COLUMN nexusauth.authorization_codes.amr IS '认证方法引用列表，以空格分隔。';
COMMENT ON COLUMN nexusauth.authorization_codes.is_used IS '授权码是否已被使用，用于保证一次性消费。';
COMMENT ON COLUMN nexusauth.authorization_codes.expires_at IS '授权码过期时间。';
COMMENT ON COLUMN nexusauth.authorization_codes.created_at IS '授权码创建时间。';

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

COMMENT ON TABLE nexusauth.refresh_tokens IS 'OAuth 刷新令牌表，保存刷新令牌哈希、授权范围、撤销与过期状态。';
COMMENT ON COLUMN nexusauth.refresh_tokens.id IS '刷新令牌记录唯一标识。';
COMMENT ON COLUMN nexusauth.refresh_tokens.token_hash IS '刷新令牌原始令牌的 SHA-256 哈希，以无填充 Base64Url 编码。';
COMMENT ON COLUMN nexusauth.refresh_tokens.client_id IS '刷新令牌所属 OAuth 客户端标识。';
COMMENT ON COLUMN nexusauth.refresh_tokens.user_id IS '刷新令牌所属用户 ID。';
COMMENT ON COLUMN nexusauth.refresh_tokens.scope IS '刷新令牌允许的授权范围，以空格分隔。';
COMMENT ON COLUMN nexusauth.refresh_tokens.claims_json IS '签发给刷新令牌的 OIDC claims 请求参数，JSON 格式。';
COMMENT ON COLUMN nexusauth.refresh_tokens.is_revoked IS '刷新令牌是否已撤销。';
COMMENT ON COLUMN nexusauth.refresh_tokens.expires_at IS '刷新令牌过期时间。';
COMMENT ON COLUMN nexusauth.refresh_tokens.created_at IS '刷新令牌创建时间。';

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

COMMENT ON TABLE nexusauth.device_authorizations IS 'OAuth 设备授权流程表，保存设备码、用户码及设备授权的确认状态。';
COMMENT ON COLUMN nexusauth.device_authorizations.id IS '设备授权请求唯一标识。';
COMMENT ON COLUMN nexusauth.device_authorizations.device_code_hash IS '设备码的 SHA-256 哈希，以无填充 Base64Url 编码。';
COMMENT ON COLUMN nexusauth.device_authorizations.user_code IS '展示给用户确认的设备授权用户码。';
COMMENT ON COLUMN nexusauth.device_authorizations.user_code_normalized IS '去除分隔符并转为大写后的用户码，用于唯一匹配。';
COMMENT ON COLUMN nexusauth.device_authorizations.client_id IS '发起设备授权的 OAuth 客户端标识。';
COMMENT ON COLUMN nexusauth.device_authorizations.scope IS '设备授权请求的范围，以空格分隔。';
COMMENT ON COLUMN nexusauth.device_authorizations.user_id IS '批准设备授权的用户 ID。';
COMMENT ON COLUMN nexusauth.device_authorizations.status IS '设备授权状态：Pending、Approved、Denied 或 Consumed。';
COMMENT ON COLUMN nexusauth.device_authorizations.polling_interval_seconds IS '设备端查询令牌的最小轮询间隔秒数。';
COMMENT ON COLUMN nexusauth.device_authorizations.expires_at IS '设备授权请求过期时间。';
COMMENT ON COLUMN nexusauth.device_authorizations.created_at IS '设备授权请求创建时间。';
COMMENT ON COLUMN nexusauth.device_authorizations.authorized_at IS '设备授权被批准或拒绝的时间。';
COMMENT ON COLUMN nexusauth.device_authorizations.last_polled_at IS '设备端最近一次轮询令牌的时间。';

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

COMMENT ON TABLE nexusauth.token_blacklist_entries IS '令牌黑名单表，记录已撤销令牌的 JWT ID、类型和有效期限。';
COMMENT ON COLUMN nexusauth.token_blacklist_entries.id IS '令牌黑名单记录唯一标识。';
COMMENT ON COLUMN nexusauth.token_blacklist_entries.jti IS '被撤销令牌的 JWT ID。';
COMMENT ON COLUMN nexusauth.token_blacklist_entries.token_type IS '被撤销令牌的类型。';
COMMENT ON COLUMN nexusauth.token_blacklist_entries.subject IS '被撤销令牌的主体标识。';
COMMENT ON COLUMN nexusauth.token_blacklist_entries.expires_at IS '被撤销令牌的原过期时间。';
COMMENT ON COLUMN nexusauth.token_blacklist_entries.revoked_at IS '令牌撤销时间。';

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

COMMENT ON TABLE nexusauth.scim_service_principal_credentials IS 'SCIM 服务主体凭据表，保存 SCIM 调用方令牌哈希、权限范围和生命周期状态。';
COMMENT ON COLUMN nexusauth.scim_service_principal_credentials.id IS 'SCIM 服务主体凭据唯一标识。';
COMMENT ON COLUMN nexusauth.scim_service_principal_credentials.name IS 'SCIM 服务主体凭据名称，全局唯一。';
COMMENT ON COLUMN nexusauth.scim_service_principal_credentials.token_hash IS 'SCIM 持有者令牌的 SHA-256 哈希，以无填充 Base64Url 编码。';
COMMENT ON COLUMN nexusauth.scim_service_principal_credentials.scopes IS 'SCIM 凭据允许的权限范围列表，JSON 数组格式。';
COMMENT ON COLUMN nexusauth.scim_service_principal_credentials.is_active IS 'SCIM 凭据是否启用。';
COMMENT ON COLUMN nexusauth.scim_service_principal_credentials.expires_at IS 'SCIM 凭据过期时间，为空表示永不过期。';
COMMENT ON COLUMN nexusauth.scim_service_principal_credentials.last_used_at IS 'SCIM 凭据最近一次认证使用时间。';
COMMENT ON COLUMN nexusauth.scim_service_principal_credentials.created_at IS 'SCIM 凭据创建时间。';
COMMENT ON COLUMN nexusauth.scim_service_principal_credentials.revoked_at IS 'SCIM 凭据撤销时间，为空表示未撤销；撤销后不可重新启用。';

CREATE UNIQUE INDEX ix_scim_service_principal_credentials_name
    ON nexusauth.scim_service_principal_credentials (name);
CREATE UNIQUE INDEX ix_scim_service_principal_credentials_token_hash
    ON nexusauth.scim_service_principal_credentials (token_hash);

ALTER TABLE nexusauth.users ADD CONSTRAINT fk_users_provisioned_by_credential
    FOREIGN KEY (provisioned_by_credential_id) REFERENCES nexusauth.scim_service_principal_credentials (id)
    ON DELETE SET NULL;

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

COMMENT ON TABLE nexusauth.open_api_credentials IS '只读 Open API 访问凭据表，保存机器访问令牌哈希、目标类型、权限范围和生命周期状态。';
COMMENT ON COLUMN nexusauth.open_api_credentials.id IS 'Open API 访问凭据唯一标识。';
COMMENT ON COLUMN nexusauth.open_api_credentials.name IS 'Open API 访问凭据名称，全局唯一。';
COMMENT ON COLUMN nexusauth.open_api_credentials.token_hash IS 'Open API 持有者令牌的 SHA-256 哈希，以无填充 Base64Url 编码。';
COMMENT ON COLUMN nexusauth.open_api_credentials.target_type IS '凭据可访问的目标类型：application 或 service_resource。';
COMMENT ON COLUMN nexusauth.open_api_credentials.scopes IS 'Open API 凭据允许的权限范围列表，JSON 数组格式。';
COMMENT ON COLUMN nexusauth.open_api_credentials.is_active IS 'Open API 凭据是否启用。';
COMMENT ON COLUMN nexusauth.open_api_credentials.expires_at IS 'Open API 凭据过期时间，为空表示永不过期。';
COMMENT ON COLUMN nexusauth.open_api_credentials.last_used_at IS 'Open API 凭据最近一次认证使用时间。';
COMMENT ON COLUMN nexusauth.open_api_credentials.created_at IS 'Open API 凭据创建时间。';
COMMENT ON COLUMN nexusauth.open_api_credentials.revoked_at IS 'Open API 凭据撤销时间，为空表示未撤销；撤销后不可重新启用。';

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

COMMENT ON TABLE nexusauth.webauthn_credentials IS 'WebAuthn/Passkey 凭据表，保存用户认证器的公钥、凭据 ID 和防克隆计数器。';
COMMENT ON COLUMN nexusauth.webauthn_credentials.id IS 'WebAuthn 凭据唯一标识。';
COMMENT ON COLUMN nexusauth.webauthn_credentials.user_id IS '凭据所属用户 ID。';
COMMENT ON COLUMN nexusauth.webauthn_credentials.credential_id IS '认证器生成的 WebAuthn 凭据 ID，全局唯一。';
COMMENT ON COLUMN nexusauth.webauthn_credentials.public_key_cose IS 'COSE 格式编码的认证器公钥。';
COMMENT ON COLUMN nexusauth.webauthn_credentials.signature_counter IS '认证器签名计数器最新值，用于防克隆检测。';
COMMENT ON COLUMN nexusauth.webauthn_credentials.aaguid IS '认证器型号标识（AAGUID）。';
COMMENT ON COLUMN nexusauth.webauthn_credentials.transports IS '认证器支持的传输方式列表，JSON 数组格式。';
COMMENT ON COLUMN nexusauth.webauthn_credentials.is_backup_eligible IS '认证器是否支持备份。';
COMMENT ON COLUMN nexusauth.webauthn_credentials.is_backed_up IS '认证器凭据当前是否已备份。';
COMMENT ON COLUMN nexusauth.webauthn_credentials.display_name IS '用户为认证器设置的显示名称。';
COMMENT ON COLUMN nexusauth.webauthn_credentials.created_at IS 'WebAuthn 凭据创建时间。';
COMMENT ON COLUMN nexusauth.webauthn_credentials.last_used_at IS 'WebAuthn 凭据最近一次认证使用时间。';
COMMENT ON COLUMN nexusauth.webauthn_credentials.disabled_at IS 'WebAuthn 凭据停用时间，为空表示未停用。';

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

COMMENT ON TABLE nexusauth.webauthn_challenges IS 'WebAuthn 注册与认证挑战表，保存短期一次性挑战状态及流程 token 哈希。';
COMMENT ON COLUMN nexusauth.webauthn_challenges.id IS 'WebAuthn 挑战记录唯一标识。';
COMMENT ON COLUMN nexusauth.webauthn_challenges.token_hash IS '流程 token 的 SHA-256 哈希，以十六进制字符串保存。';
COMMENT ON COLUMN nexusauth.webauthn_challenges.purpose IS '挑战用途：registration 表示注册，authentication 表示认证。';
COMMENT ON COLUMN nexusauth.webauthn_challenges.user_id IS '挑战关联的用户 ID；认证挑战在完成验证前可为空。';
COMMENT ON COLUMN nexusauth.webauthn_challenges.options_json IS 'WebAuthn 服务端生成的挑战选项，JSON 格式。';
COMMENT ON COLUMN nexusauth.webauthn_challenges.return_url IS '流程完成后返回的地址。';
COMMENT ON COLUMN nexusauth.webauthn_challenges.remember_me IS '用户是否选择保持登录状态。';
COMMENT ON COLUMN nexusauth.webauthn_challenges.expires_at IS '挑战过期时间。';
COMMENT ON COLUMN nexusauth.webauthn_challenges.consumed_at IS '挑战被消费的时间，为空表示尚未使用。';
COMMENT ON COLUMN nexusauth.webauthn_challenges.created_at IS '挑战创建时间。';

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

COMMENT ON TABLE nexusauth.consent_requests IS 'OAuth 用户授权请求表，保存待用户确认的授权请求及其审批、拒绝、消费状态。';
COMMENT ON COLUMN nexusauth.consent_requests.id IS '授权请求记录唯一标识。';
COMMENT ON COLUMN nexusauth.consent_requests.request_id_hash IS '授权请求标识的 SHA-256 哈希，以无填充 Base64Url 编码。';
COMMENT ON COLUMN nexusauth.consent_requests.user_id IS '发起授权请求的用户 ID。';
COMMENT ON COLUMN nexusauth.consent_requests.query IS '原始授权查询字符串，用于恢复授权交互上下文。';
COMMENT ON COLUMN nexusauth.consent_requests.status IS '授权请求状态：Pending、Approved、Denied 或 Consumed。';
COMMENT ON COLUMN nexusauth.consent_requests.remember IS '用户是否选择记住本次授权。';
COMMENT ON COLUMN nexusauth.consent_requests.created_at IS '授权请求创建时间。';
COMMENT ON COLUMN nexusauth.consent_requests.expires_at IS '授权请求过期时间。';
COMMENT ON COLUMN nexusauth.consent_requests.approved_at IS '授权请求批准时间。';
COMMENT ON COLUMN nexusauth.consent_requests.consumed_at IS '授权请求消费时间。';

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

COMMENT ON TABLE nexusauth.consent_grants IS 'OAuth 用户授权记录表，保存用户对客户端、授权范围和声明集合的已记住授权。';
COMMENT ON COLUMN nexusauth.consent_grants.id IS '授权记录唯一标识。';
COMMENT ON COLUMN nexusauth.consent_grants.user_id IS '授权所属用户 ID。';
COMMENT ON COLUMN nexusauth.consent_grants.client_id IS '获授权的 OAuth 客户端标识。';
COMMENT ON COLUMN nexusauth.consent_grants.scope_normalized IS '规范化后的授权范围，空格分隔、去重并排序。';
COMMENT ON COLUMN nexusauth.consent_grants.claims IS '用户同意的精确 claims 值，不进行 JSON 或空白规范化。';
COMMENT ON COLUMN nexusauth.consent_grants.claims_match_key IS 'claims 的确定性匹配键：无 claims 时为 n，否则为 v: 加 SHA-256 值。';
COMMENT ON COLUMN nexusauth.consent_grants.created_at IS '授权记录创建时间。';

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

COMMENT ON TABLE nexusauth.user_recovery_codes IS '用户多因素认证恢复码表，保存一次性恢复码的哈希和使用状态。';
COMMENT ON COLUMN nexusauth.user_recovery_codes.id IS '恢复码记录唯一标识。';
COMMENT ON COLUMN nexusauth.user_recovery_codes.user_id IS '恢复码所属用户 ID。';
COMMENT ON COLUMN nexusauth.user_recovery_codes.code_hash IS '一次性恢复码的 SHA-256 哈希，以十六进制字符串保存。';
COMMENT ON COLUMN nexusauth.user_recovery_codes.created_at IS '恢复码创建时间。';
COMMENT ON COLUMN nexusauth.user_recovery_codes.used_at IS '恢复码使用时间，为空表示尚未使用。';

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

COMMENT ON TABLE nexusauth.second_factor_recovery_audits IS '第二因素恢复审计表，记录管理员重置用户第二因素的原因和操作者。';
COMMENT ON COLUMN nexusauth.second_factor_recovery_audits.id IS '第二因素恢复审计记录唯一标识。';
COMMENT ON COLUMN nexusauth.second_factor_recovery_audits.actor_id IS '执行重置操作的管理员用户 ID。';
COMMENT ON COLUMN nexusauth.second_factor_recovery_audits.user_id IS '被重置第二因素的用户 ID。';
COMMENT ON COLUMN nexusauth.second_factor_recovery_audits.reason IS '管理员执行第二因素恢复的原因。';
COMMENT ON COLUMN nexusauth.second_factor_recovery_audits.occurred_at IS '第二因素恢复操作发生时间。';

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

COMMENT ON TABLE nexusauth.email_verification_challenges IS '邮箱验证码挑战表，保存验证码哈希、加盐值、有效期和失败次数。';
COMMENT ON COLUMN nexusauth.email_verification_challenges.challenge_key IS '邮箱验证挑战的唯一键，由邮箱、用途和绑定值派生。';
COMMENT ON COLUMN nexusauth.email_verification_challenges.normalized_email IS '规范化后的目标邮箱地址。';
COMMENT ON COLUMN nexusauth.email_verification_challenges.purpose IS '验证码用途，例如 login 或 reset-password。';
COMMENT ON COLUMN nexusauth.email_verification_challenges.salt IS '用于计算验证码哈希的随机盐值。';
COMMENT ON COLUMN nexusauth.email_verification_challenges.code_hash IS '加盐验证码的 SHA-256 哈希，固定 32 字节。';
COMMENT ON COLUMN nexusauth.email_verification_challenges.expires_at IS '验证挑战过期时间。';
COMMENT ON COLUMN nexusauth.email_verification_challenges.failed_attempts IS '当前验证码错误尝试次数。';
COMMENT ON COLUMN nexusauth.email_verification_challenges.created_at IS '验证挑战创建时间。';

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

COMMENT ON TABLE nexusauth.administrative_audit_logs IS '管理端操作审计日志表，记录经过脱敏处理的管理员写操作元数据。';
COMMENT ON COLUMN nexusauth.administrative_audit_logs.id IS '管理端审计记录唯一标识。';
COMMENT ON COLUMN nexusauth.administrative_audit_logs.occurred_at IS '管理操作发生时间。';
COMMENT ON COLUMN nexusauth.administrative_audit_logs.audit_outcome IS '操作结果：Succeeded、Denied、Failed 或 Faulted。';
COMMENT ON COLUMN nexusauth.administrative_audit_logs.audit_action IS '审计动作名称，格式为 Controller.Action。';
COMMENT ON COLUMN nexusauth.administrative_audit_logs.actor_id IS '操作者用户 ID，匿名操作时为空。';
COMMENT ON COLUMN nexusauth.administrative_audit_logs.authentication IS '操作者认证方式：Bearer、Cookie、Anonymous 或 Unknown。';
COMMENT ON COLUMN nexusauth.administrative_audit_logs.http_method IS '管理操作的 HTTP 方法。';
COMMENT ON COLUMN nexusauth.administrative_audit_logs.status_code IS '管理操作返回的 HTTP 状态码。';
COMMENT ON COLUMN nexusauth.administrative_audit_logs.target_id IS '被操作目标的标识，来自路由参数 id。';
COMMENT ON COLUMN nexusauth.administrative_audit_logs.credential_id IS '被操作凭据的标识，来自路由参数 credentialId。';
COMMENT ON COLUMN nexusauth.administrative_audit_logs.route IS '管理操作对应的路由模板。';
COMMENT ON COLUMN nexusauth.administrative_audit_logs.trace_id IS '用于关联请求日志的追踪标识。';

CREATE INDEX IF NOT EXISTS ix_administrative_audit_logs_occurred_at
    ON nexusauth.administrative_audit_logs (occurred_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS ix_administrative_audit_logs_action_occurred_at
    ON nexusauth.administrative_audit_logs (audit_action, occurred_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS ix_administrative_audit_logs_actor_occurred_at
    ON nexusauth.administrative_audit_logs (actor_id, occurred_at DESC, id DESC)
    WHERE actor_id IS NOT NULL;

COMMIT;
