# Host SMTP 配置与发信验证

邮件能力属于 [NexusAuth.Host](NexusAuth.Host使用手册.md)。Workbench + Dashboard 的部署与管理操作见 [Workbench 使用手册](Workbench使用手册.md)。

## 1. 当前实现与启动前提

Host 已通过 `AddNexusAuthSmtp` 注册 `SmtpOptions`、启动校验、`IEmailSender` 和 MailKit SMTP 传输。邮箱验证码已经接入登录、个人邮箱管理和找回密码。注册表单填写邮箱不会自动完成邮箱验证。

Host 从 [`appsettings.json`](../src/NexusAuth.Host/appsettings.json) 读取 `Smtp` 节点，再读取 `appsettings.{环境}.json` 并使用其中的同名字段覆盖基础配置。`{环境}` 对应启动时的 `ASPNETCORE_ENVIRONMENT`，例如 Development 环境读取 `appsettings.Development.json`。Host 通过 `Smtp.Enabled` 控制邮件能力：默认 `false`，未配置邮件服务时可以直接启动；改为 `true` 后，如果缺少 Host、用户名、密码或有效发件人，`ValidateOnStart` 会阻止 Host 启动。关闭 SMTP 后，邮件发送和验证码流程不可用。

Host 的 SMTP 参数不使用 `NEXUSAUTH_SMTP_*` 或 `Smtp__*` 环境变量。配置写在本进程实际读取的 `appsettings.json` 或对应的 `appsettings.{环境}.json` 中；后者适合保存部署环境的值。

### 数据库状态与升级

邮箱验证码挑战、失败次数和一次性消费状态存储在 PostgreSQL，由使用同一数据库及 `nexusauth` schema 的实例共享。全新数据库使用 [`production-init.sql`](../production-init.sql)，其中已包含共享验证码挑战表。发送冷却按 `Smtp:VerificationCodeCooldownSeconds` 配置，默认 60 秒；每个 Host 进程对每个邮箱每小时最多发送 10 封。这些发送限流状态只存在于进程内存，节点间不共享，重启后清零。

已有数据库必须在启动升级后的 Host 前先备份并核对连接目标，然后开启 `ON_ERROR_STOP=1` 执行 [`20261205_01_email_verification_state.sql`](../database/migrations/20261205_01_email_verification_state.sql)：

```bash
psql --host=127.0.0.1 --port=5432 --username=YOUR_DATABASE_USER \
  --dbname=nexusauth --set=ON_ERROR_STOP=1 \
  --file=database/migrations/20261205_01_email_verification_state.sql
```

该迁移是增量迁移，只新增验证码挑战表和相关索引，可重复执行。迁移不会创建或删除历史 `nexusauth.email_verification_rate_limits` 表；已有该表的数据库会保留其中数据，新版本不再读取、写入或清理该表。所有提供邮箱验证码服务的实例都必须升级并连接同一数据库及 `nexusauth` schema；切换期间不要混跑旧的进程内存验证码版本和新的数据库挑战版本。运行时数据库账号需要验证码挑战表的常规 DML 权限；执行迁移或初始化还需要在 `nexusauth` schema 中创建表和索引的权限。

本次迁移不需要新增 SMTP 配置。现有验证码冷却、有效期配置和用户流程保持不变。多实例需要全局发送限流时，应在网关或专门的共享限流组件实施。

周期清理随 Host 的 `DataRetention` 配置运行：默认每 5 分钟删除过期挑战。关闭 `DataRetention:Enabled` 会停止这项清理。历史邮箱限流表不会由新版本自动清理或删除。

## 2. 源码运行时的配置

- 基础默认值放在 `appsettings.json`。
- 开发、测试或生产环境的覆盖值放在对应的 `appsettings.{环境}.json`。
- 启用前替换示例中的邮箱和 SMTP 授权码；密码通常使用邮箱服务商生成的 SMTP 授权码，配置文件中的实际密码不要提交到仓库。

`appsettings.{环境}.json` 中的最小启用示例：

```json
{
  "Smtp": {
    "Enabled": true,
    "Host": "smtp.qq.com",
    "Port": 465,
    "Security": "SslOnConnect",
    "Username": "your-account@qq.com",
    "Password": "REPLACE_WITH_SMTP_AUTHORIZATION_CODE",
    "FromAddress": "your-account@qq.com",
    "FromName": "NexusAuth",
    "VerificationCodeCooldownSeconds": 60,
    "VerificationCodeLifetimeMinutes": 5
  }
}
```

| `Smtp` 配置 | 校验与含义 |
| --- | --- |
| `Enabled` | `false` 时跳过连接配置校验，发送服务拒绝发信 |
| `Host` / `Port` | Host 必填；端口范围 `1..65535` |
| `Security` | 只接受 `SslOnConnect` 或 `StartTls`；按服务商配置选择，常用端口分别为 465 / 587 |
| `Username` / `Password` | 启用时均必填 |
| `FromAddress` / `FromName` | 发件地址必填，必须是单个合法邮箱；名称用于邮件显示 |
| `VerificationCodeCooldownSeconds` | 发送冷却，范围 `1..3600` 秒，默认 60 |
| `VerificationCodeLifetimeMinutes` | 验证码有效期，范围 `1..60` 分钟，默认 5；不得短于冷却时间 |

修改配置后重新启动 Host。运行容器时，需要确保更新后的 `appsettings.json` 或 `appsettings.{环境}.json` 已进入镜像，或通过卷覆盖容器 `/app` 下的对应文件。

## 3. Docker Compose 与直接部署

Host 的 Compose 服务直接使用镜像内 `/app/appsettings.json` 和 `/app/appsettings.{环境}.json`，环境文件中的 `ASPNETCORE_ENVIRONMENT` 决定加载哪个覆盖文件。Host 的 `.env`、`sso.env` 和 Compose `environment` 不再配置 SMTP 参数。

启用邮件时，需要同时提供真实 SMTP 主机、用户名、密码和发件地址。本地开发可直接编辑上面的 JSON 配置文件；需要把配置留在容器外时，可在 Compose 覆盖文件中把对应配置文件只读挂载到 `/app`，例如：

```yaml
services:
  sso:
    environment:
      ASPNETCORE_ENVIRONMENT: Production
    volumes:
      - ./appsettings.Production.json:/app/appsettings.Production.json:ro
```

`ASPNETCORE_ENVIRONMENT` 和挂载文件名必须使用同一个环境名称，且配置文件权限应仅允许部署账号读取。示例中的占位值不能直接用于实际发信。

```bash
docker compose -f docker-compose.yml -f docker-compose.smtp.local.yml up -d db sso
```

不启用邮件时，保持 `Smtp.Enabled=false` 即可，不需要创建 SMTP 覆盖文件或 Host SMTP 环境变量。直接部署的 [`sso.env.example`](../deploy/direct/sso.env.example) 同样只保留非 SMTP 环境配置。

## 4. 页面使用步骤

### 邮箱绑定、变更与解绑

1. 登录 Host，进入 `/account/email`。
2. 输入目标邮箱、当前密码，以及账号要求的 TOTP，发送验证码。
3. 输入验证码并提交，完成绑定或变更。
4. 解绑也需要当前密码和适用的 TOTP。成功变更或解绑会撤销已有会话，需要重新登录。

### 邮箱验证码登录

1. 在 Host `/account/login` 切换到邮箱登录，输入已验证邮箱。
2. 发送并填写验证码；绑定 TOTP 的账号继续完成第二因素验证。
3. 公开发码入口对不存在或不可用账号返回统一提示，页面提示成功不代表一定发信。

### 忘记密码

1. 打开 `/account/forgot-password`，填写已验证邮箱，按页面要求完成滑块校验并发码。
2. 输入验证码、新密码，以及账号要求的 TOTP。
3. 重置成功后重新登录；已有令牌和会话会被撤销。

当前验证码为 6 位数字，按 `verify-email`、`reset-password`、`login` 区分用途。验证码最多允许 5 次错误校验；有效验证码在冷却结束后仍有效时不会重复发出。验证码挑战、失败次数和一次性消费状态保存在 PostgreSQL，并由使用同一数据库及 `nexusauth` schema 的实例共享。发送冷却默认 60 秒，每个 Host 进程对每个邮箱每小时最多发送 10 封；节点间不共享，重启后清零。

## 5. 验证与排错

先检查启动日志中的 OptionsValidationException，再检查 SMTP 连接、TLS 和认证日志。邮件服务记录服务器、端口、TLS 模式和失败阶段，避免将密码、验证码或正文作为诊断内容。服务端确认提交也不保证邮件已进入收件箱，应同时检查垃圾箱和服务商投递策略。

常见问题：

| 现象 | 检查方向 |
| --- | --- |
| Host 无法启动，提示 SMTP 配置缺失 | 仅当 `Smtp.Enabled=true` 时发生；补全配置文件或改回 `false` |
| 修改配置后行为不变 | 检查 `ASPNETCORE_ENVIRONMENT`、配置文件名、容器挂载路径，并重启 Host 容器 |
| 认证失败 | SMTP 服务是否开启；使用授权码；用户名是否为完整邮箱 |
| TLS 连接失败 | 核对服务商要求的端口与 `Security`，避免混用 465 / StartTls |
| 页面显示已发送但没有邮件 | 核对账号是否存在、启用且邮箱已验证；检查当前 Host 进程的冷却、每小时 10 封上限、SMTP 日志及收件箱 |
| 验证码意外失效 | 检查有效期、用途、错误次数、是否已被消费，以及所有实例是否已升级并连接同一数据库和 `nexusauth` schema |

仓库包含不发送真实邮件的验证测试，可在根目录运行：

```bash
dotnet test tests/NexusAuth.Host.IntegrationTests/NexusAuth.Host.IntegrationTests.csproj --filter 'FullyQualifiedName~EmailVerificationCodeServiceTests|FullyQualifiedName~EmailServiceRegistrationTests|FullyQualifiedName~EmailAccountServiceSecurityTests'
dotnet test tests/NexusAuth.Host.IntegrationTests/NexusAuth.Host.IntegrationTests.csproj --filter 'FullyQualifiedName~SmtpEmailSenderTests&FullyQualifiedName!~Configured_live_qq_smtp_can_send_test_message'
```

[`SmtpEmailSenderTests`](../tests/NexusAuth.Host.IntegrationTests/SmtpEmailSenderTests.cs) 另有真实发信测试 `Configured_live_qq_smtp_can_send_test_message`。在测试项目的未提交本地文件 `tests/NexusAuth.Host.IntegrationTests/smtp.qq.local.json` 中提供以下三个字段：

```json
{
  "Username": "your-qq-number@qq.com",
  "AuthorizationCode": "REPLACE_WITH_SMTP_AUTHORIZATION_CODE",
  "Recipient": "recipient@example.invalid"
}
```

`Recipient` 默认保留为占位值 `recipient@example.invalid`。真实测试还要求进程环境显式设置 `NEXUSAUTH_RUN_LIVE_SMTP_TEST=true`，否则会在读取本地配置前输出“未发送”并安全返回。设置该开关后，如果本地文件不存在，或 `Username`、`AuthorizationCode`、`Recipient` 缺失、为空，或 `Recipient` 仍为占位值，测试同样会输出未发送原因并返回。需要实际投递时，只在这个私有本地文件中填写真实收件地址，然后显式启用并选择真实发信测试：

```bash
NEXUSAUTH_RUN_LIVE_SMTP_TEST=true \
  dotnet test tests/NexusAuth.Host.IntegrationTests/NexusAuth.Host.IntegrationTests.csproj \
  --no-restore \
  --filter 'FullyQualifiedName~Configured_live_qq_smtp_can_send_test_message'
```

成功日志不会打印收件人邮箱。不要把 `smtp.qq.local.json` 或其中任何凭据、收件地址提交到仓库；测试通过也不等于邮件一定已进入收件箱。

## 6. 对照代码

- [SMTP 配置与校验](../src/NexusAuth.Shared/Email/SmtpOptions.cs)
- [SMTP 服务注册](../src/NexusAuth.Shared/Email/EmailServiceCollectionExtensions.cs)
- [发送服务](../src/NexusAuth.Shared/Email/SmtpEmailSender.cs)
- [真实 SMTP 传输](../src/NexusAuth.Shared/Email/MailKitSmtpTransport.cs)
- [验证码服务](../src/NexusAuth.Application/Services/Email/EmailVerificationCodeService.cs)
- [账号邮箱业务](../src/NexusAuth.Application/Services/Email/EmailAccountService.cs)
- [Host SMTP 注册](../src/NexusAuth.Host/Program.cs)
