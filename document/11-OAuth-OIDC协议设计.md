# OAuth 2.0 / OIDC 协议设计

本文是 NexusAuth 当前 OAuth 2.0 / OpenID Connect Provider 的行为说明。它解释授权请求如何校验、错误何时回跳、PKCE 如何按客户端生效，以及 token endpoint 如何处理客户端认证冲突。

本文描述的是实现边界，不代表 NexusAuth 已实现所有 OAuth/OIDC 扩展。接入方可先阅读 [NexusAuth.Host 使用手册](./NexusAuth.Host使用手册.md) 的协议接入章节；管理工作台的部署及 BFF 登录见 [Workbench 使用手册](./Workbench使用手册.md)。

## 0. 端点总览

Provider 默认地址为 `http://localhost:5100`；生产环境应使用 HTTPS Issuer。`/connect/token`、`/connect/deviceauthorization`、`/connect/introspect` 和 `/connect/revocation` 这几个 POST 端点要求 `application/x-www-form-urlencoded`；授权和登出确认入口使用 GET 查询参数，登出执行使用带防伪令牌的 POST，UserInfo 使用 Bearer 头，并在需要客户端身份的端点提供已登记的客户端认证。

| 方法 | 端点 | 用途 | 客户端认证 |
|---|---|---|---|
| GET | `/.well-known/openid-configuration` | OIDC Discovery | 否 |
| GET | `/.well-known/jwks.json` | Provider 签名公钥 | 否 |
| GET | `/connect/authorize` | Authorization Code 授权请求 | 否，用户在 Provider 会话中登录 |
| POST | `/connect/token` | 授权码、client credentials、device code、refresh token 换取令牌 | 是 |
| GET/POST | `/connect/userinfo` | 使用 Bearer access token 读取用户信息 | Bearer token |
| POST | `/connect/deviceauthorization` | 创建设备授权请求 | 是 |
| POST | `/connect/introspect` | 检查 access token 或 ID token 状态 | 是 |
| POST | `/connect/revocation` | 撤销 access token 或 refresh token | 是 |
| GET/POST | `/connect/endsession` | OIDC RP-Initiated Logout 确认/执行 | 按 `id_token_hint` 校验，POST 要求防伪令牌 |
| GET/POST | `/device` | 用户输入设备码并批准/拒绝 | Provider Cookie |
| GET/POST | `/account/login` | Provider 用户登录 | Provider Cookie |

标准 Scope 字符串集中声明在 `src/NexusAuth.Shared/OAuth/OidcScopes.cs` 的 `NexusAuth.Shared.OAuth.OidcScopes`，由后端复用 `openid`、`profile`、`email`、`phone`、`address`、`offline_access` 六个 `const`。Discovery 的 `scopes_supported` 当前只列 `openid`、`profile`、`email`、`phone` 和 `offline_access`，不列 `address`，因为 NexusAuth 当前没有可发布的地址数据。业务 API scope 由客户端与 API resource 的登记关系决定，不应假设所有业务 scope 都会出现在 Discovery 中。

### 协议值的代码定义

除 Scope 外，以下协议值也集中定义在 `src/NexusAuth.Shared/OAuth/`，命名空间为 `NexusAuth.Shared.OAuth`：

| 常量类型 | 使用场景 |
|---|---|
| `OAuthClientAuthenticationMethods` | 客户端认证方式，如 `ClientSecretBasic`、`PrivateKeyJwt` |
| `OAuthGrantTypes` | grant 校验、Token Endpoint 策略注册和客户端请求 |
| `OAuthClientAssertionTypes` | `client_assertion_type` 的 JWT Bearer 值 |
| `OAuthResponseTypes` / `OAuthResponseModes` | 授权响应类型和响应模式 |
| `PkceMethods` | PKCE challenge 方法 |
| `OidcPromptValues` | 授权请求的 prompt 值 |

这些定义使用 `const string`，可直接用于默认参数和策略注册 Attribute，例如 `[KeyedService(typeof(ITokenGrantStrategy), OAuthGrantTypes.AuthorizationCode)]`。`OAuthClient` 及 `WeChatMiniProgramGrantTypes` 原有公开常量保留为兼容别名，值引用共享定义；新代码直接引用共享类型。`OAuthGrantTypes.WeChatMiniProgram` 是 NexusAuth 自定义扩展，不是标准 OAuth grant。

工作台前端在 `admin/src/NexusAuth.Workbench.Dashboard/src/constants/oauth.ts` 集中定义客户端认证方式和 grant 值，并从常量对象推导认证方式类型；下拉选项从后端元数据接口取得。协议 JSON/表单字段名、外部配置示例和响应断言中的协议字面量按各自用途保留，不能仅因拼写相同就替换成其他语义的常量。常量定义不代表额外启用了某个授权方式，实际支持集合由现有校验和策略注册决定。

## 1. 设计目标

NexusAuth 的核心目标是让 Web/BFF、服务端应用、机器客户端和受限设备可以使用一套可验证、可审计的认证流程：

- 只把授权响应发送到已登记且精确匹配的回调地址；
- 将客户端认证、授权请求校验和令牌校验分成清晰的阶段；
- 对错误使用 OAuth 标准错误码和 HTTP 语义；
- 在安全可回跳时保留 `state`，在不安全时宁可停留在 Provider 页面；
- 以客户端配置为边界启用 PKCE，不用一个全局开关覆盖所有客户端；
- 不通过隐式降级来掩盖凭据冲突、签名算法错误或错误的认证方式。

当前支持授权码、client credentials、device code、refresh token、OIDC Discovery/JWKS/UserInfo/ID Token/RP-Initiated Logout，以及 `client_secret_basic`、`client_secret_post`、`client_secret_jwt`、`private_key_jwt`。当前不支持 public client `none`、PAR、JAR、JARM、DPoP、mTLS、动态注册和 CIBA。

## 2. 授权请求验证顺序

授权端点是 `/connect/authorize`，当前支持 `response_type=code`。为了避免把错误回传给攻击者控制的地址，验证顺序有意分为“安全边界”和“业务条件”两个阶段：

1. **读取安全边界参数**：先读取 `client_id` 和 `redirect_uri`。缺少任意一项时，本地返回 `invalid_request`，不会向请求中的地址回跳。
2. **查找客户端**：客户端必须存在且启用。未知或停用的 `client_id` 不能安全回跳，因为请求还没有建立可信的客户端上下文。
3. **精确验证回调地址**：`redirect_uri` 必须与客户端登记值逐字匹配。协议、Host、端口、路径和大小写都不能被模糊比较。匹配成功后，才建立“允许错误回跳”的安全边界。
4. **验证响应类型和模式**：只接受 `response_type=code`；`response_mode` 只接受 `query` 或 `form_post`。回调地址已经确认安全但模式未知时，Provider 按默认 `query` 回传 `invalid_request`；这不会采用请求中未知的响应方式。
5. **验证 grant 和 scope**：客户端必须允许 `authorization_code`；每个 scope 必须在客户端允许列表中，并且对应的资源处于启用状态。非法 scope 返回 `invalid_scope`，而不是让应用层异常冒泡成 HTTP 500。
6. **按客户端验证 PKCE**：读取客户端的 `require_pkce`，检查 `code_challenge` 与 `code_challenge_method`。只接受 `S256`，不接受 `plain` 或未知方法。
7. **验证 OIDC 参数**：解析 `claims` JSON，检查 `prompt` 组合和 `max_age` 等条件。无效 JSON 或互斥 prompt 返回 `invalid_request`。
8. **处理用户会话和同意**：无登录会话时进入登录页；`prompt=none` 无法静默完成时，安全回跳 `login_required`。需要同意时进入确认页，并将已校验的授权上下文带回流程。
9. **签发一次性授权码**：授权码绑定 `client_id`、`redirect_uri`、scope、用户、PKCE challenge 和 OIDC 上下文，并设置过期时间。
10. **构造响应**：成功时返回 `code` 和原始 `state`。如果业务步骤在安全边界之后失败，返回同样的错误字段和 `state`，但永远不把 token 或 verifier 放进 URL/表单。

其中第 2、3 步决定“能不能回跳”，第 4 步以后决定“回跳什么错误”。这能同时避免开放重定向和非法 scope 导致的异常。

## 3. 授权错误响应决策

### 3.1 安全回跳条件

只有同时满足以下条件时，Provider 才把错误发送到客户端：

- 找到了启用的客户端；
- `redirect_uri` 与登记值精确匹配；
- 错误发生在上述安全边界建立之后。

如果 `response_mode` 缺失，Provider 使用默认的 `query`。如果它是未知值，但客户端和回调地址已经通过验证，Provider 同样使用默认 `query` 安全回传 `invalid_request`，不会执行未知模式。

安全回跳包含：

```text
error=<OAuth error code>
error_description=<human-readable description, optional>
state=<original state, when supplied>
```

`state` 只在安全回跳时原样带回，客户端必须把它与登录开始时保存的值比较。Provider 不会把 `client_secret`、授权码、access token、refresh token 或 `code_verifier` 放到错误响应中。

### 3.2 不安全请求

以下情况不回跳：缺少 `client_id` 或 `redirect_uri`、未知客户端、客户端停用、`redirect_uri` 不匹配，或者无法证明回调地址已经登记。Provider 直接返回本地 HTTP 错误页面或 JSON 错误。

这是有意的安全选择：即使请求中带有 `state`，也不能为了回传错误而信任一个尚未验证的回调地址。

### 3.3 错误码和 HTTP 语义

| 阶段 | 错误码 | 典型原因 | 是否回跳 |
|------|--------|----------|----------|
| 授权请求 | `invalid_request` | 缺少参数、非法 `response_mode`、PKCE 参数格式错误、claims JSON 无效 | 回调已安全确认时回跳，否则本地返回 |
| 授权请求 | `invalid_scope` | 请求 scope 不在客户端允许列表或资源未启用 | 同上 |
| 授权请求 | `unauthorized_client` | 客户端未允许 `authorization_code` | 同上 |
| 授权请求 | `unsupported_response_type` | `response_type` 不是 `code` | 已安全确认时回跳，否则本地返回 |
| 静默登录 | `login_required` | `prompt=none` 但没有有效登录或 `max_age` 已过期 | 安全回跳 |
| token endpoint | `invalid_client` | 客户端不存在、凭据错误、认证方式不匹配或认证冲突 | HTTP 401，不使用授权回调 |
| token endpoint | `invalid_grant` | 授权码已使用/过期、回调地址不一致、PKCE verifier 错误，或兑换前客户端/scope/resource 重验失败 | HTTP 400 |
| token endpoint | `invalid_request` | 缺少 `grant_type`、`code` 或 `refresh_token` | HTTP 400 |
| token endpoint | `unauthorized_client` | 客户端未允许当前 grant | HTTP 400 |

token endpoint 的 `invalid_client` 必须返回 `401 Unauthorized` 和 `WWW-Authenticate`，例如：

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Basic realm="NexusAuth"
Content-Type: application/json

{"error":"invalid_client","error_description":"Invalid client authentication."}
```

客户端应根据 `error` 和状态码处理，不应依赖描述文字。`WWW-Authenticate` 的 challenge 用于说明需要客户端认证，不代表服务端会接受任意认证方式。

## 4. PKCE 状态矩阵

PKCE 策略属于客户端元数据。Provider 不应把所有客户端都硬编码为同一种行为，也不应因为 `require_pkce=false` 就关闭已提交的 challenge 校验。

| 客户端配置 | 授权请求 | 授权码存储 | token 请求 | 结果 |
|---|---|---|---|---|
| `require_pkce=true` | 有 `S256` challenge | 存储 challenge 和 method | 必须有正确 verifier | 成功 |
| `require_pkce=true` | 缺 challenge | 不签发 code | - | `invalid_request` |
| `require_pkce=true` | method 为 `plain`/未知 | 不签发 code | - | `invalid_request` |
| `require_pkce=false` | 没有 challenge | code 不含 PKCE 约束 | 可省略 verifier | 仅可信机密客户端建议使用 |
| `require_pkce=false` | 有 `S256` challenge | 存储 challenge 和 method | 必须有正确 verifier | 成功 |
| 任意配置 | 有 `plain`/未知 method | 不签发 code | - | `invalid_request` |
| 已存 challenge | 任意 | 已绑定 challenge | verifier 缺失或不匹配 | `invalid_grant` |

`code_challenge` 不能代替 `state`，`state` 不能代替 PKCE。前者保护授权码兑换，后者让客户端确认回调属于当前浏览器会话；OIDC 客户端还应使用 `nonce` 关联 ID Token。

## 5. Token Endpoint 行为

`POST /connect/token` 只接受 `application/x-www-form-urlencoded`。请求先解析并验证客户端身份，再按 `grant_type` 进入对应分支；普通业务参数错误不会被包装成 `invalid_client`。

### authorization_code

请求至少包含 `grant_type=authorization_code`、`code` 和与授权请求完全一致的 `redirect_uri`。授权码在数据库中只保存 SHA-256 哈希，绑定客户端、用户、scope、回调地址、PKCE challenge 和 OIDC 上下文，默认有效期为 10 分钟，并且只能成功消费一次。

兑换时，Provider 在消费授权码前重新检查当前客户端仍允许 `authorization_code`、授权码中的 `redirect_uri` 仍在当前客户端登记、当前 PKCE 配置仍满足原 challenge 约束，并重新验证已授予 scope 仍属于客户端且对应 API resource 仍处于启用状态。上述重验失败时返回 `invalid_grant`，并在消费一步之前退出，因此不会消费该授权码。

如果授权请求包含 `openid`，响应会包含 ID Token；如果 scope 包含 `offline_access` 且客户端允许 `refresh_token`，响应会包含 refresh token。缺少或错误的 `code_verifier`、授权码已使用、过期、客户端不匹配或回调地址不一致，通常返回 `invalid_grant`。

当授权码兑换同时签发 refresh token 时，授权码中保存的 `ClaimsJson` 会随 refresh token 一并持久化。后续 refresh token 兑换出的 access token 继续携带该 claims 请求，轮换产生的新 refresh token 也保留同一值，从而让授权时声明的 `userinfo` claims 及其 `value`/`values` 约束在后续刷新中继续生效。

### client_credentials

请求包含 `grant_type=client_credentials` 和客户端允许的 `scope`。该流程代表客户端而不是用户，只签发 access token，不签发 ID Token 或 refresh token。客户端仍必须通过登记的认证方式完成认证，并且 scope 必须属于其允许的 API resources。

### refresh_token

请求包含 `grant_type=refresh_token` 和 `refresh_token`，`scope` 可选，客户端必须重新认证。省略 `scope` 时，新 access token 沿用 refresh token 保存的原 grant scope；提供 `scope` 时只能请求原 grant scope 的子集，用于缩小本次 access token scope，不能扩大权限。响应中的 `scope` 表示本次 access token 实际获得的范围。

Provider 先核对 refresh token 与当前认证客户端的绑定，再处理 revoked token 的重放语义；其他客户端不能通过出示该 token 触发原 token family 的撤销。随后检查用户状态、绝对过期时间，并要求整个原 grant 在当前客户端配置和活动 API resource 下仍然有效。客户端、grant、scope 或资源权限已被移除时，刷新失败，不能借助原 refresh token 绕过权限变更；这种情况需要重新授权。轮换得到的新 refresh token 保留原 grant scope，而不是本次缩小后的 access token scope。

refresh token 的 claims 请求保存在 `refresh_tokens.claims_json`，数据库列类型为 nullable `text`。刷新时该值写入新 access token，原子轮换写入的新 refresh token 继续继承该值。现有数据库必须先执行根目录的 `refresh-token-claims-upgrade.sql`；升级前已经签发的 refresh token 没有原始 claims 快照，迁移后也无法恢复或推断，需要重新授权才能重建原始 `value`/`values` 约束。

旧 token 在新 token 原子写入时撤销，客户端必须原子地保存轮换结果，旧值再次使用会失败。

### device_code

设备流程使用 grant type `urn:ietf:params:oauth:grant-type:device_code`，请求包含 `device_code` 并重新完成客户端认证。设备码状态包括：

- `authorization_pending`：用户还没有完成批准；
- `slow_down`：轮询过于频繁，客户端应按响应增加间隔；
- `expired_token`：设备码超过生命周期；
- `access_denied`：用户拒绝授权；
- 成功后设备码被一次性消费，不能再次兑换。

每次有效轮询在消费已批准的设备码前，都会按当前客户端配置重新验证 device code grant、持久化 scope 以及对应 API resource 是否仍处于启用状态。重验失败时返回 `invalid_grant`，且不消费该一次性设备码。

Provider 默认设备码有效期为 15 分钟，实际值由 `Jwt:DeviceCodeLifetimeMinutes` 决定。设备客户端应使用响应中的 `interval`，并遵循 `Retry-After`，不要固定高频请求。

## 6. 客户端认证互斥规则

客户端在注册时选择一个 `token_endpoint_auth_method`。请求进入 token、introspection、revocation 或 device authorization 这类需要客户端身份的端点后，Provider 按以下规则处理：

| 注册方式 | 合法请求形态 | 关键验证 |
|------|------|------|
| `client_secret_basic` | `Authorization: Basic base64(client_id:client_secret)` | Basic 解码成功、client ID 存在、密钥正确。 |
| `client_secret_post` | 表单 `client_id` + `client_secret` | 表单身份与客户端注册方式一致、密钥正确。 |
| `client_secret_jwt` | 表单 `client_assertion_type` + `client_assertion` | `HS256`、`iss/sub`、`aud`、`exp`、`jti` 和共享密钥均正确。 |
| `private_key_jwt` | 表单 `client_assertion_type` + `client_assertion` | `RS256`、`iss/sub`、`aud`、`exp`、`jti` 和已登记 JWKS 均正确。 |

以下情况一律拒绝为 `invalid_client`，不会静默回退：

- Basic 头存在，同时又提供不同的表单 `client_id` 或 `client_secret`；
- 提供 `client_secret`，同时提供 JWT assertion；
- 提供多个互相矛盾的客户端身份来源；
- Basic 编码非法、分隔符缺失或 assertion 类型不正确；
- 客户端登记为一种认证方式，却使用另一种方式；
- assertion 的签名算法、audience、issuer、subject、有效期或 `jti` 不正确；
- 同一个 `jti` 在有效期内重复使用。

普通业务参数错误不应伪装成认证错误：缺少 `grant_type`、`code`、`refresh_token` 或 `device_code` 使用 `invalid_request`；客户端身份已识别但未获准使用 grant 时使用 `unauthorized_client`；客户端身份无法验证时使用 `invalid_client` 和 HTTP 401。

## 7. 响应模式实现

### query

成功响应使用 HTTP 302，将 `code` 和 `state` 作为查询参数追加到已经登记的回调地址：

```text
https://client.example.com/signin-oidc?code=...&state=...
```

错误也使用查询参数，但只在安全回跳条件满足时执行。

### form_post

成功或安全错误响应使用一个不包含外部脚本的自动提交 HTML form，把字段以 POST 发送到登记的回调地址。客户端必须对 `application/x-www-form-urlencoded` POST 做 CSRF/状态校验，不能仅凭“收到 POST”就建立登录会话。

`response_mode=form_post` 不是 JARM：表单字段仍是普通 OAuth 响应参数，不是签名的 JWT。JARM 当前未实现。

## 8. OIDC 能力与登出

### Discovery、ID Token 和 UserInfo

OIDC Discovery 通过 `/.well-known/openid-configuration` 发布授权、token、UserInfo、JWKS、设备授权、introspection、revocation 和登出端点，以及当前支持的响应类型、grant、认证方式和 `S256`。签名公钥通过 `/.well-known/jwks.json` 发布。

授权码兑换只有在授权请求包含 `openid` scope 时才签发 ID Token。ID Token 使用 RS256，`aud` 是客户端 ID；授权请求中的 `nonce` 会绑定到授权码并写入 ID Token，客户端必须验证 issuer、audience、签名、有效期和 nonce。ID Token 的有效期跟随 access token 生命周期。

`claims` 参数中的 `id_token` 与 `userinfo` 是两个独立 section：ID Token 只读取 `id_token` section，UserInfo 只读取 `userinfo` section，两者不会互相串用。每个 section 内的 `value`、`values` 等匹配约束继续生效；显式 claim 请求还必须落在已授予 scope 覆盖的用户 claim 范围内。这里的 scope gate 是 NexusAuth 的保守权限策略，不应表述为 OIDC 强制要求所有单项 claim 都必须请求同名 scope。

UserInfo 从 access token 中携带的 claims 请求恢复 `userinfo` section 及其值约束，因此授权码签发 refresh token、refresh 换发 access token 和 refresh token 轮换都必须保留 `ClaimsJson`。旧的、升级前签发且 `claims_json` 为 `NULL` 的 refresh token 不具备这一上下文，不能恢复当时的原始 claims 请求。

`GET /connect/userinfo` 和 `POST /connect/userinfo` 都只接受有效的用户 access token，不接受 ID Token、refresh token 或客户端凭据 token。access token 必须包含 `openid` scope；缺少 `openid` 时返回 `403 insufficient_scope`。仅包含 `openid` 时，响应至少有 `sub`；增加 `profile` 后才可返回 `name`、`preferred_username` 等资料 claim，`email` 和 `phone` 相关 claim 分别要求对应 scope。token 无效、已撤销、不是 access token 或对应用户已停用时返回 `401 invalid_token`。UserInfo 响应始终设置 `Cache-Control: no-store`。

`/connect/userinfo` 与 `/connect/introspect` 还会按当前持久化状态重验客户端启用状态、`AllowedScopes`、客户端与 API resource 的关联和资源启用状态。客户端停用、资源停用、scope/grant 或关联撤回会推进各自的 `access_tokens_invalid_before` 截止点；token 的签发时间不晚于截止点，或不晚于实体的 `CreatedAt` 时返回 inactive。新签发的 access token 同时包含标准整秒 `iat` 和受签名保护的微秒级 `iat_us`；在线校验要求二者表示同一秒并优先使用 `iat_us`。重新启用客户端或资源、增加 scope/grant 或新增资源关联也只在发生实际变化时推进截止点，以淘汰撤销事务未提交期间基于旧快照签发的 token。删除后以相同 `client_id` 或 audience 重建实体时，更早签发的 token 也不会借用新实体复活。升级已有数据库必须应用 `database/migrations/20261205_03_access_token_grant_state.sql`。

这些保证属于在线校验。业务 API 如果只离线验证 JWT 签名和有效期，客户端/资源停用及权限撤回不会立即传播；它必须调用 introspection、使用 Workbench 的在线校验，或实现等价的数据库状态检查。基于 SQL 的关联删除 cutoff 使用 `clock_timestamp()`，表示语句实际执行时刻而不是事务开始时刻。升级前签发且没有 `iat_us` 的旧 token 仍按整秒 `iat` 保守判断，与截止点或实体创建时间同一秒时会被拒绝；升级后的 token 在 `iat_us` 超出范围、格式错误或与标准 `iat` 不一致时 fail closed。

### RP-Initiated Logout

客户端通过 GET 调用 `/connect/endsession` 时，如果提供 `post_logout_redirect_uri`，必须同时提供有效的 `id_token_hint`。Provider 会根据 ID Token 识别客户端，并要求登出回调地址与客户端登记值精确匹配。GET 只显示确认页，不修改 Cookie、会话或 Token；用户提交带防伪令牌的 POST 后：

1. 按 Cookie 中的 `sid` 撤销当前 SSO session，不影响同一用户的其他设备和 OAuth Token；
2. 清除 Provider 登录 Cookie；
3. 将可选的 `state` 追加到已验证的登出回调地址并重定向。

没有合法回调地址时，Provider 重定向到 `/`。只提供 `post_logout_redirect_uri` 而没有 `id_token_hint` 会返回 `invalid_request`；不要把任意外部地址当作登出回调。

## 9. 扩展边界

### 已实现的协议能力

- Authorization Code、Client Credentials、Device Authorization、Refresh Token；
- OIDC Discovery、JWKS、ID Token、UserInfo 和 RP-Initiated Logout；
- PKCE `S256`；
- `response_mode=query`、`response_mode=form_post`；
- `client_secret_basic`、`client_secret_post`、`client_secret_jwt`、`private_key_jwt`；
- authorization code 一次性消费、refresh token 轮换和客户端边界校验。

### 尚未实现的扩展

| 扩展 | 未实现的原因/边界 |
|------|----------------|
| PAR | 当前没有保存请求对象的推送端点；授权请求直接进入 `/connect/authorize`。 |
| JAR | 当前不接受签名 `request` JWT，不会以 JWT 替代普通授权参数。 |
| JARM | `form_post` 仍是普通参数表单，不提供签名授权响应 JWT。 |
| DPoP | access token 是 Bearer token，不绑定 DPoP 公钥。 |
| mTLS | 不通过客户端证书完成 token endpoint 认证，也不绑定证书到 token。 |
| 动态注册 | 客户端必须由 Workbench 或受控数据库流程登记。 |
| public client `none` | 当前 token endpoint 设计为机密客户端，需要登记的 secret 或 JWT 认证。 |
| CIBA | 没有 backchannel authentication 请求和用户确认轮询。 |

这些扩展不能通过放宽 `redirect_uri`、关闭 PKCE 或允许认证方式混用来“模拟”。如果目标是 FAPI、金融级开放平台或跨组织第三方生态，应先为请求对象、密钥轮换、sender-constrained token 和一致性测试单独建立设计。

## 10. 安全理由总结

1. 先验证 `client_id` 和精确 `redirect_uri`，避免开放重定向和错误信息泄露。
2. 非法 scope 作为可处理的 `invalid_scope` 返回，避免未经处理的异常变成 500，也避免签发超出客户端权限的 code。
3. 按客户端读取 `require_pkce`，兼容可信旧后端，同时让新客户端默认得到 PKCE 保护。
4. 认证来源互斥，避免攻击者利用“优先 Basic”或“回退表单”的实现差异绕过策略。
5. `invalid_client` 使用 401 和认证 challenge，让标准 OAuth 客户端能够正确区分“重新认证”和“业务参数错误”。
6. `state` 只在安全回跳时保留，既支持客户端防 CSRF，又不为不可信 redirect URI 提供错误投递通道。
7. 将 PAR/JAR/JARM/DPoP/mTLS 等未实现能力明确写入边界，避免接入方误把普通参数或 Bearer token 当成更高强度的安全机制。
