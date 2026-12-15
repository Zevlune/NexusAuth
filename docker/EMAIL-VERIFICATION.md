# 邮箱验证码

入口：个人中心 `/account/email`，邮箱验证码登录 `/account/login?mode=email`，找回密码 `/account/forgot-password`。

账号先使用原密码登录个人中心，验证邮箱所有权。绑定/更换邮箱需验证当前密码；账号已绑定 TOTP 时还需动态码。验证成功后撤销现有会话和刷新令牌，请重新登录。只有已绑定邮箱、启用且未锁定的账号可使用邮箱验证码登录和密码找回；已配置的登录 TOTP 仍会执行，密码找回也不会绕过已绑定的 TOTP。

沿用账号已有邮箱作为绑定邮箱；个人中心新增或更换邮箱时必须收到验证码后才能保存。

## 发件配置

Host 从 `appsettings.json` 的 `Smtp` 节点读取邮件参数，再使用 `appsettings.{环境}.json` 中同名字段覆盖基础配置。`{环境}` 对应进程的 `ASPNETCORE_ENVIRONMENT`；Compose 中对应容器 `/app/appsettings.json` 和 `/app/appsettings.{环境}.json`。Host 的 SMTP 参数不使用 `NEXUSAUTH_SMTP_*` 或 `Smtp__*` 环境变量，`.env`、`sso.env` 与 Compose `environment` 不需要配置 SMTP。

`Smtp.Enabled` 是邮件总开关。默认 `false` 时 Host 可以无邮件配置启动；改成 `true` 后，Host、Username、Password 和有效的 FromAddress 均必填，缺失时启动校验会失败。一个完整的覆盖节点如下，请在对应环境的实际配置文件中替换占位值，并避免把真实授权码提交到仓库：

```json
{
  "Smtp": {
    "Enabled": true,
    "Host": "smtp.qq.com",
    "Port": 465,
    "Security": "SslOnConnect",
    "Username": "发件邮箱",
    "Password": "REPLACE_WITH_SMTP_AUTHORIZATION_CODE",
    "FromAddress": "发件邮箱",
    "FromName": "NexusAuth",
    "VerificationCodeCooldownSeconds": 60,
    "VerificationCodeLifetimeMinutes": 5
  }
}
```

支持 QQ、163 及其他标准 SMTP 服务商；安全模式只允许 `SslOnConnect` 或 `StartTls`，端口应按邮件服务商要求配置。收件地址不能替代发件账号与授权码。`VerificationCodeCooldownSeconds` 是按钮倒计时和后端发送间隔，单位秒，范围 1～3600；`VerificationCodeLifetimeMinutes` 是验证码有效期，单位分钟，范围 1～60。冷却不得超过验证码有效期。

镜像会包含构建时发布目录中的配置文件。生产部署可把实际配置只读挂载到 `/app`，并让文件名与 `ASPNETCORE_ENVIRONMENT` 一致。修改配置后重启容器；如果配置被构建进镜像，则先重新构建镜像。已有验证码的到期时间不会因修改配置而延长或缩短。

```bash
docker compose -f docker-compose.yml -f docker-compose.local.yml up -d sso
```

部署示例默认不配置 Host SMTP；启用前确认实际运行环境加载的是所需配置文件。发送失败不会返回验证码，验证码、授权码和邮件正文不输出到日志；公共发送接口统一返回不泄露账号是否存在的提示。

## 服务复用

`NexusAuth.Shared.Email` 提供 `IEmailSender`、SMTP 配置和 MailKit SMTP 实现及 `AddNexusAuthSmtp(configuration)` 注册入口；`NexusAuth.Application.Services.Email` 提供验证码发送/消费服务、邮箱账号业务及 `AddNexusAuthEmail(configuration)` 注册入口（内部注册 Shared 发信能力）。Host 和 Workbench API 均注册了通用邮件能力，其他业务服务可注入 `IEmailSender` 发送通知或密码重置邮件，不依赖 Host 页面项目。

Workbench 是独立进程，不受 Host 的 `appsettings*.json` 或本次 Host SMTP 环境变量清理影响。它需在自己的配置中设置 `Smtp`，也可以继续使用 Workbench 自身的 SMTP 环境变量；注册服务不等于启用发信。管理员密码重置仍通过已有权限校验后的业务入口执行。邮箱验证码挑战、失败次数和一次性消费状态存储在 PostgreSQL，由连接同一数据库及 `nexusauth` schema 的验证码服务实例共享。每个 Host 进程独立在内存中维护邮箱发送冷却和每小时 10 封额度，节点间不共享，重启后清零；多实例部署若要求全局发送限流，需由反向代理、网关或专门的共享限流组件实现。

## 发送日志

Host 记录 SMTP 失败为 Error，包含异常详情、服务器、端口、安全模式和失败阶段：`connect-tls`（连接或 TLS）、`authenticate`（账号或授权码认证）、`send`（邮件提交）。SMTP 接收成功记录 Information；这代表服务器接受邮件，不保证最终进入收件箱。发送冷却、SMTP 禁用等拒绝记录 Warning，账号不可用导致跳过发送记录 Information。

Compose 查看：`docker compose logs --tail=200 sso`。默认文件日志在容器 `/app/logs/nexusauth-sso-*.log`，由命名卷 `nexusauth-sso-logs` 持久化，避免非 root 运行用户受到宿主机绑定目录权限影响。配置可通过 `LuckLogging:FilePath` 修改，日志级别须允许 Warning/Error；需要查看文件时可使用 `docker compose exec sso ls /app/logs` 或 `docker compose cp`。

## 数据库升级

全新数据库直接执行当前 [`production-init.sql`](../production-init.sql)，其中已包含共享邮箱验证码挑战表，不需要再单独执行迁移。

已有数据库必须在启动升级后的版本前先备份并核对连接目标，然后开启 `ON_ERROR_STOP=1` 执行 [`20261205_01_email_verification_state.sql`](../database/migrations/20261205_01_email_verification_state.sql)：

```bash
psql --host=127.0.0.1 --port=5432 --username=YOUR_DATABASE_USER \
  --dbname=nexusauth --set=ON_ERROR_STOP=1 \
  --file=database/migrations/20261205_01_email_verification_state.sql
```

该迁移是增量迁移，只新增 `nexusauth.email_verification_challenges` 表及相关索引，可重复执行。迁移不会创建或删除历史 `nexusauth.email_verification_rate_limits` 表；已有该表的数据库会保留其中数据，新版本不再读取、写入或清理该表。所有提供邮箱验证码服务的实例都必须升级并连接同一数据库及 `nexusauth` schema；切换期间不要同时运行旧的进程内存验证码版本和新的数据库挑战版本。各实例应通过 NTP 等方式保持系统时间同步，因为挑战到期时间按应用提供的 UTC 时间计算。运行时数据库账号需要验证码挑战表的常规 DML 与清理删除权限；执行迁移或初始化还需要在 `nexusauth` schema 中创建表和索引的权限。

本次状态迁移不增加 SMTP 配置。发送冷却仍按 `Smtp:VerificationCodeCooldownSeconds` 配置，默认 60 秒；每封邮箱每小时最多发送 10 封的限制由当前 Host 进程内存维护，两种限制均不跨节点共享，重启后清零。

Host 的周期认证数据清理会删除已过期验证码挑战。清理默认每 5 分钟运行；关闭 `DataRetention:Enabled` 会停止这项清理。历史邮箱限流表不会由新版本自动清理或删除。

1.0.3 不再使用或映射邮箱验证时间字段，直接使用已有 `email` 字段。已有邮箱视为绑定邮箱，登录和找回密码仍必须验证邮件验证码。

如果曾在 1.0.2 中添加过验证时间字段，待所有服务升级后，可执行 `docker/002-email-verification.sql` 清理；这不会替代上面的邮箱验证码状态迁移。

验证码六位、单次使用、最多五次错误。发送冷却默认 60 秒并由 `Smtp:VerificationCodeCooldownSeconds` 配置，每个 Host 进程对每个邮箱每小时最多发送 10 封；这些发送限流状态只存在于当前进程内存，节点间不共享，重启后清零。验证码默认有效期 5 分钟。发送按钮倒计时并禁用，刷新、切换页面和同浏览器其他标签页继续计时。同用途、同账号密码版本存在未过期且未失效的验证码时，冷却结束后也不会重复发送或替换原验证码；请使用已有验证码，过期后才可重新发送。个人中心显示具体拒绝原因；匿名入口统一提示已发送或存在有效验证码，避免暴露账号存在性。验证码按用途和账号密码版本隔离，验证码登录/绑定/找回不能互换，修改密码使原验证码失效。匿名发送与登录保留图片验证、CSRF 校验和 IP 限流。多实例需要全局发送限流时，应在网关或专门的共享限流组件实施。

验证码挑战、失败次数和一次性消费状态存储在 PostgreSQL，并由使用同一数据库及 `nexusauth` schema 的实例共享。服务重启不会丢失这些状态，多实例可原子消费验证码。发送冷却和每小时额度属于 Host 进程内状态，节点间不共享，重启后失效。
