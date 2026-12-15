# Docker 本地预览

## 1. 准备私有环境文件

在仓库根目录将 [`.env.example`](../.env.example) 复制为未提交的 `.env`：

```bash
cp .env.example .env
```

然后在私有 `.env` 中填写以下变量。它们都没有默认值；任意一项缺失时，Compose 会拒绝启动：

- `POSTGRES_PASSWORD`：注入 `db`，作为 PostgreSQL 账号口令和首次初始化数据卷时的数据库口令。
- `NEXUSAUTH_DATABASE_CONNECTION_STRING`：注入 `sso` 和 `admin-api`，供 Host 与 Workbench API 连接数据库。这是容器内连接串，数据库主机必须使用 Compose 服务名 `db`；连接串中的数据库用户口令必须与 `POSTGRES_PASSWORD` 一致。
- `NEXUSAUTH_SIGNING_PASSWORD`：注入 `sso`，用于打开本地开发签名 PFX/P12。它必须与证书文件的实际口令一致。
- `NEXUSAUTH_WORKBENCH_CLIENT_SECRET`：注入 `admin-api`，供 Workbench 使用对应的 OAuth 客户端凭据。

`.env` 只用于当前机器的私有配置，不得提交到仓库。仓库中的 `.env.example` 只能保留占位符。

## 2. 启动本地预览

完成 `.env` 后，在仓库根目录运行：

```bash
docker compose -f docker-compose.yml -f docker-compose.local.yml up -d --build
```

基础 [`docker-compose.yml`](../docker-compose.yml) 保持 Production 安全默认：Host 使用生产型配置模板、HTTPS 占位域名和 `CookieSecurePolicy=Always`，Swagger 默认关闭，日志、签名材料和 Data Protection 密钥使用命名卷。`docker-compose.local.yml` 是隔离本地演示的唯一显式入口：它只在该覆盖文件中把 Host 切到 `Development`，挂载 [`host.local.appsettings.json`](host.local.appsettings.json) 和 [`workbench.local.appsettings.json`](workbench.local.appsettings.json)，启用本地 HTTP、`SameAsRequest` Cookie、localhost WebAuthn 和 Swagger。不要把这些本地值复制到生产模板。

## 3. 暴露凭据的轮换

已有部署如果使用过曾经暴露的凭据，应保留现有数据卷，先备份数据库和必要的私有配置，再在计划窗口内通过受控的数据库管理流程轮换账号口令。将新口令同步到 `.env` 的 `POSTGRES_PASSWORD` 和 `NEXUSAUTH_DATABASE_CONNECTION_STRING`。不要为了轮换凭据默认丢弃已有卷；只有在另行确认数据可丢弃并完成必要备份后，才重建开发数据卷。

同时轮换 Workbench client secret、签名材料和签名口令，并检查数据库中是否复用了旧管理员口令；如已复用，也应通过受控管理流程重置。Workbench Bootstrap 会在 `admin-api` 启动时比较数据库中的客户端密钥与 `Auth:ClientSecret`，不一致时同步替换共享密钥哈希，因此更新 `NEXUSAUTH_WORKBENCH_CLIENT_SECRET` 后重启 `admin-api` 即可完成客户端密钥同步。签名环境变量只提供 PFX/P12 解密口令，必须与现有文件口令一致；如果需要更换口令，应同时按部署流程重新生成或重加密证书，单纯修改环境变量不会修改文件口令。轮换完成后重启对应服务，再次确认 `.env` 仍被忽略且没有进入版本控制。

## 4. 入口

入口：

- Workbench 管理台：http://localhost:5560
- 个人中心：http://localhost:5100/account
- Passkey 管理：http://localhost:5100/account/passkeys

本地预览默认不创建管理员。需要登录 Workbench 时，在 Host 的 appsettings 中配置 `BootstrapAdmin` 的用户名和密码，或使用数据库中已有的管理员；如果账号已经存在，保留其现有密码。

本地预览已开启拖动图片验证码，提交账号密码后会弹出拼图验证。

登录来源 IP 的可信代理配置和 Docker Desktop NAT 限制见 [CLIENT-IP.md](CLIENT-IP.md)。
邮箱验证码、邮箱登录及找回密码的 SMTP 配置见 [EMAIL-VERIFICATION.md](EMAIL-VERIFICATION.md)。

可选 `docker-compose.local.yml` 在新数据卷初始化三个演示账号：

| 用户名 | 密码 | 状态 |
| --- | --- | --- |
| demo.alice | DemoPass123! | 启用 |
| demo.bob | DemoPass123! | 启用 |
| demo.disabled | DemoPass123! | 停用，不能登录 |

管理员登录 Workbench 后，通过“用户管理 → 详情”查看用户资料和凭据信息。普通用户从个人中心添加自己的 Passkey。初始化不伪造 Passkey 或 TOTP，绑定需要真实设备完成。浏览器必须使用 `localhost`，以匹配当前 Passkey RP ID 和 Origin。

Host 的 Issuer 配置在 `docker/host.local.appsettings.json`，Workbench 的 Authority 默认通过 `NEXUSAUTH_JWT_ISSUER` 指定。容器内的 `localhost` 指向容器自身，不能用于 `admin-api` 访问 `sso`。容器化预览启动前，应将两处设置为浏览器和 `admin-api` 都能通过同一 DNS/IP 访问、并路由到 Provider 的同一个地址。Dashboard Nginx 通过 Compose DNS 转发到 `admin-api:8080`。

初始化脚本只在新数据库卷上自动执行。已有本项目数据卷可单独添加演示数据，重复执行保留已有账号与密码：

```bash
docker compose -f docker-compose.yml -f docker-compose.local.yml exec -T db psql -U nexusauth -d nexusauth -v ON_ERROR_STOP=1 -f /docker-entrypoint-initdb.d/010-local-demo.sql
```

数据库、签名材料、Data Protection 密钥和日志均持久化在项目命名卷中。常规停止使用 `docker compose -f docker-compose.yml -f docker-compose.local.yml stop`，保留数据。HTTP 入口仅绑定本机回环地址。本地演示密码与固定 SCIM 测试凭据仅用于此预览环境。
