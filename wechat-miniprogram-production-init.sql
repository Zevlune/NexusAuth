-- Incremental setup: run against the existing NexusAuth database with psql.
-- AppId/AppSecret are server configuration and must never appear in this script.
BEGIN;

CREATE TABLE IF NOT EXISTS nexusauth.user_external_identities (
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

COMMENT ON TABLE nexusauth.user_external_identities IS '用户绑定的第三方身份标识';
COMMENT ON COLUMN nexusauth.user_external_identities.id IS '第三方身份绑定记录的唯一标识';
COMMENT ON COLUMN nexusauth.user_external_identities.user_id IS '对应的 NexusAuth 用户标识';
COMMENT ON COLUMN nexusauth.user_external_identities.provider IS '第三方身份提供方类型';
COMMENT ON COLUMN nexusauth.user_external_identities.issuer IS '签发该身份标识的应用或发行方标识';
COMMENT ON COLUMN nexusauth.user_external_identities.subject IS '第三方身份提供方签发的用户唯一标识，在同一 provider 和 issuer 下唯一；微信小程序对应 OpenID（issuer 为 AppID）。';
COMMENT ON COLUMN nexusauth.user_external_identities.union_id IS '第三方平台用于跨应用关联用户的统一标识';
COMMENT ON COLUMN nexusauth.user_external_identities.created_at IS '身份绑定创建时间';
COMMENT ON COLUMN nexusauth.user_external_identities.last_authenticated_at IS '最近一次使用该第三方身份完成认证的时间';

CREATE UNIQUE INDEX IF NOT EXISTS ux_user_external_identities_provider_issuer_subject
    ON nexusauth.user_external_identities (provider, issuer, subject);
CREATE INDEX IF NOT EXISTS ix_user_external_identities_provider_issuer_union_id
    ON nexusauth.user_external_identities (provider, issuer, union_id)
    WHERE union_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS ix_user_external_identities_user_id
    ON nexusauth.user_external_identities (user_id);

-- New installations may also run this after production-init.sql.
-- Existing clients are deliberately left unchanged. Review their method/grants
-- in Workbench; choose a separate public client if the name is already used.
INSERT INTO nexusauth.oauth_clients
    (id, client_id, client_name, token_endpoint_auth_method, redirect_uris,
     post_logout_redirect_uris, allowed_scopes, allowed_grant_types,
     require_pkce, is_active, created_at)
VALUES
    ('78ca78de-2987-4f5c-bb29-e72126162b40', 'wechat-miniapp', '微信小程序', 'none',
     '[]'::jsonb, '[]'::jsonb, '["openid","profile","offline_access"]'::jsonb,
     '["urn:nexusauth:grant-type:wechat_miniprogram","refresh_token"]'::jsonb,
     false, true, CURRENT_TIMESTAMP)
ON CONFLICT (client_id) DO NOTHING;

COMMIT;
