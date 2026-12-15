# Workbench 安全加固专项说明（#61 / #85 / #89）

本文介绍 Workbench 管理审计、浏览器请求校验与待完成登录的来源配额。

## 管理写操作审计（#61 Workbench 部分）

`WorkbenchAdministrativeAuditMiddleware` 位于 Workbench 认证管线中，对所有 MVC 控制器写操作（`POST`、`PUT`、`PATCH`、`DELETE`）生成审计事件，不论最终成功、被拒绝还是失败。审计事件由 `IWorkbenchAdministrativeAuditSink` 承载；默认实现 `WorkbenchLogAdministrativeAuditSink` 写入结构化日志：

- 日志类别：`NexusAuth.Workbench.AdministrativeAudit`
- 事件 ID：`6100`（`AdministrativeWrite`）
- 字段：结果、动作、操作者 ID、认证方式、HTTP 方法、状态码、目标 GUID、凭据 GUID、路由模板、Trace ID

脱敏边界：

- 不读取、不记录请求体、响应体、查询字符串、Cookie、Authorization 头、客户端密钥、令牌、密码、JWK、用户显示名或异常消息。
- 路由中的目标只接受可解析为 GUID 的 `id` / `credentialId`；其余值记为 `none`，避免用户输入进入日志。
- 操作者只记录可解析为 GUID 的主体 ID；无法识别时记为 `anonymous`。
- 审计 sink 故障不会改写原请求结果，也不会覆盖原控制器异常。

默认实现先写入结构化日志，再通过独立 PostgreSQL 连接写入 `nexusauth.administrative_audit_logs`。已有数据库需执行 `database/migrations/20261215_03_administrative_audits.sql`。管理员可通过 `GET /api/administrative-audits` 按动作、操作者、结果、认证方式与时间范围查询，每页最多 100 条。SCIM 用户写操作另记结构化事件 `6101`，不进入此表。

## Cookie 写操作同源/防伪校验（#85）

SDK 新增 `INexusAuthBrowserRequestValidator`，并在 Workbench 管线中通过 `UseNexusAuthBrowserWriteProtection()` 执行。规则如下：

1. 安全方法（`GET`、`HEAD`、`OPTIONS`、`TRACE`）不受影响。
2. 只有由 SDK Cookie 方案认证的主体执行写操作校验。
3. 只有实际通过 `setup.BearerScheme` 认证的主体才获得 Bearer 豁免；仅存在 `Authorization` 头不构成豁免。
4. 校验优先读取单个 `Origin` 头；缺少 `Origin` 时回退到 `Referer`。缺失、格式错误、多值、`null` 或不在允许来源内均返回 `403`，响应为 `{ "error": "invalid_request_origin" }`。
5. 允许来源由三部分组成：
   - 当前请求按受信转发头还原后的有效来源；
   - `Auth:Frontend:BaseUri`（未设置时取 `Auth:PostLogoutRedirectUri`）的来源；
   - 显式配置的 `Auth:BrowserRequests:AllowedOrigins`。

配置示例：

```json
{
  "Auth": {
    "BrowserRequests": {
      "AllowedOrigins": []
    }
  }
}
```

反向代理部署仍须只信任明确的代理地址或网段：

```json
{
  "Security": {
    "ForwardedHeadersEnabled": true,
    "KnownProxies": "",
    "KnownNetworks": "172.30.56.0/28"
  }
}
```

代理应保留外部 `Host`，或由运维在 `AllowedOrigins` 中明确写出浏览器入口来源。SDK 不处理 `X-Forwarded-Host`，避免代理丢失端口时与浏览器 `Origin` 不一致。

前端适配结论：Dashboard 与 API 同源部署时无需改动。浏览器会自动为同源写请求发送 `Origin` 或 `Referer`，且 `Frontend:BaseUri` 已覆盖 Vite 本地代理和当前部署入口。仅当 Dashboard 托管在额外来源时，才需要把该来源加入 `Auth:BrowserRequests:AllowedOrigins`。使用 Bearer 的无头客户端无需浏览器来源头。

SDK 的 `POST /api/auth/logout` 端点本身也执行同一校验；Workbench 中间件覆盖管理控制器和登出接口。

## 登录状态按来源配额（#89 Workbench 部分）

`Auth:FlowState` 新增 `PerSourceCapacity`，默认值为 `100`；全局 `Capacity` 默认仍为 `10000`。来源分区由 `NexusAuthSourcePartition` 统一计算：

- IPv4 按地址分区，IPv4-mapped IPv6 还原为 IPv4；
- IPv6 按 `/64` 分区；
- 缺少远端地址时使用 `unknown`。

`OpenIdConnectFlowState.BeginAsync` 会对来源分区做 SHA-256 摘要后写入 `FlowState.SourceKey`，不把原始 IP 写入 Redis。InMemory 与 Redis 实现都会：

- 在写入时同时检查全局容量和来源配额；
- 在消费、主动取消、主动移除和过期清理时释放来源配额；
- 对全局或来源配额耗尽统一抛出 `FlowStateCapacityExceededException`，登录接口返回 HTTP `429` 和 `too_many_login_requests`。

Redis 原子脚本新增来源计数键 `{KeyPrefix}:v2:sources`。带来源的流程记录使用 `v3` 前缀，包含浏览器绑定摘要和来源摘要；原始 `SourceKey`、verifier 与 nonce 只存在于 Data Protection 加密载荷中。旧 `v2` 记录仍可读取，未带来源的既有调用继续只受全局容量约束。

配置示例：

```json
{
  "Auth": {
    "FlowState": {
      "Provider": "InMemory",
      "Capacity": 10000,
      "PerSourceCapacity": 100,
      "Lifetime": "00:10:00"
    }
  }
}
```

## 验证与部署

配置 `NEXUSAUTH_TEST_POSTGRES_CONNECTION` 和 `NEXUSAUTH_TEST_REDIS` 指向隔离测试实例后，运行 `dotnet test tests/NexusAuth.Workbench.Api.IntegrationTests`。多前端部署需要在 `Auth:BrowserRequests:AllowedOrigins` 中登记额外来源。
