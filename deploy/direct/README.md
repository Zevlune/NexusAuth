# NexusAuth 直接部署模板

[`compose.yml`](compose.yml) 是生产型直接部署样例。它不在容器内终止 TLS，SSO 和 Dashboard 的发布端口默认只绑定宿主机 `127.0.0.1`，应由外部反向代理终止 TLS 后转发；不要把 `5100` 或 `5560` 直接暴露到公网或非回环网卡。

## 准备部署文件

1. 将 `postgres.env.example`、`sso.env.example`、`workbench.env.example` 分别复制为同目录的私有文件 `postgres.env`、`sso.env`、`workbench.env`，并按实际数据库、域名和签名材料填写。
2. 将 `sso.appsettings.example.json` 和 `workbench.appsettings.example.json` 分别复制为 `sso.appsettings.json` 和 `workbench.appsettings.json`。这两个文件以及 `signing/` 目录已被 `.gitignore` 和 `.dockerignore` 排除。
3. 在私有环境或 Compose 项目 `.env` 中显式设置 `NEXUSAUTH_HOST_IMAGE`、`NEXUSAUTH_WORKBENCH_API_IMAGE`、`NEXUSAUTH_WORKBENCH_DASHBOARD_IMAGE`。生产应使用带摘要的引用，例如 `registry.example.com/nexusauth-host@sha256:<digest>`；本地验证可使用固定版本标签，不要使用 `latest`。
4. 将签名 PFX/P12 文件放到 `signing/nexusauth-signing.pfx`，并确保容器运行用户 UID/GID `1654` 对只读挂载的 `/run/secrets/nexusauth-signing.pfx` 有读权限。证书口令只放在私有 `sso.appsettings.json` 或受控密钥注入中。

路径映射的 `sso.appsettings.json` 也必须对容器 UID/GID `1654:1654` 可读。建议在平台的映射权限中设置 `uid=1654`、`gid=1654`、`mode=0440` 或 `0640`。`ro` 只表示容器不能写入，不会自动增加读取权限；不要把文件映射成 root 独占的 `0600`。镜像构建阶段的 `chown` 无法修改容器启动后才挂载的文件。

## TLS 与可信代理

Compose 创建两个内部代理网络，默认子网与示例配置保持一致：

- `sso-proxy`：默认 `172.30.57.0/28`，由 `NEXUSAUTH_SSO_PROXY_SUBNET` 覆盖。Host 的 `ClientIp:KnownNetworks` 只信任该网段，并只接受从这里传来的 `X-Forwarded-For` 和 `X-Forwarded-Proto`。
- `workbench-proxy`：默认 `172.30.56.0/28`，由 `NEXUSAUTH_WORKBENCH_PROXY_SUBNET` 覆盖。Dashboard nginx 通过它访问 Workbench API，Workbench 只信任该网段。

实际部署时只把终止 TLS 的反向代理容器接入这些内部网络，并让其覆盖客户端自行提交的转发头。若修改任一子网，必须同步修改对应的挂载 appsettings，否则应用会拒绝启动或不再信任代理。不要把其他容器加入这些网络。

如果 TLS 终止在宿主机而不是代理容器中，宿主机代理经 Docker 端口映射访问容器时不会来自 `sso-proxy` 网段；此时 Host 会忽略其转发头，审计记录看到的是 Docker 网关地址。应把 TLS 代理部署为容器并接入 `sso-proxy`，或明确评估后只信任准确的宿主机网关地址。

## 非 root 运行与持久卷

Host 与 Workbench API 以 UID/GID `1654` 的 `app` 用户运行，并设置 `HOME=/home/app`。默认目录为：

- Data Protection key ring：`/home/app/.aspnet/DataProtection-Keys`
- 签名材料目录：`/app/App_Data`
- 文件日志目录：`/app/logs`

从旧版 root 镜像升级已有持久卷时，先停止服务并备份卷内容，再一次性把卷内文件所有者改为 `1654:1654`、保留已有密钥文件，然后启动新镜像。缺少这一步会导致旧 key ring 或签名文件对新用户不可读，但不要删除或重建包含现有密钥的卷。

## 本地开发

直接部署模板不用于本地 HTTP 演示。本地预览使用仓库根目录的 `docker-compose.yml` 叠加 `docker-compose.local.yml`，它显式启用本地 Host Development 配置、本地签名材料生成和 `CookieSecurePolicy=SameAsRequest`。
