# 容器镜像摘要固定

应用 Dockerfile 和第三方基础设施 Compose 使用“可读版本标签 + `@sha256:<digest>`”引用，避免标签在未审查的情况下漂移。摘要解析日期为 2026-12-15。

| 位置 | 可读版本 | 固定摘要 |
| --- | --- | --- |
| Host / Workbench API 构建 | `mcr.microsoft.com/dotnet/sdk:10.0` | `sha256:8e275ae10c1e25bad09a33afd15ae38a96fb8c7b7183b3a158a35d58e4dd46da` |
| Host / Workbench API 运行 | `mcr.microsoft.com/dotnet/aspnet:10.0` | `sha256:70aed2775011f119f2f2cca25a498b252db7bd67e6a683fd2b76ac729c21e784` |
| Dashboard 构建 | `node:22-alpine` | `sha256:2dcba0c1231f6aeb65339ab6c76a46f4c1e5f697de5a48243abdcbf50edbc498` |
| Dashboard 运行 | `nginx:1.27-alpine` | `sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` |
| PostgreSQL | `postgres:16-alpine` | `sha256:38fc304aa5b136f221507ef048367b45c83eb46f171b72bb944de128966a79d6` |
| APISIX | `apache/apisix:3.11.0-debian` | `sha256:178d1f79c2c39834f50213bf6ace90284f6b985dc8189cc50f3666d9fb1037ad` |
| etcd | `quay.io/coreos/etcd:v3.5.17` | `sha256:a055da833a7c013b836ed0822e8ec1f99b059658be255ad8d0fcd31b635ae3d6` |

## 更新流程

1. 明确要升级的版本和原因，先检查上游发布说明与已知漏洞；不要在无人审查的情况下自动替换摘要。
2. 用 `docker buildx imagetools inspect <image:tag>` 或等价的多架构清单查询方式获取当前摘要，确认它对应多架构清单而不是单一平台镜像。
3. 同时更新版本标签、摘要和本表；若某镜像的平台支持范围变化，评估构建与运行矩阵。
4. 运行 `python3 -B -m unittest discover -s tests/deployment`，再对涉及的 Compose 文件执行 `docker compose config`；应用镜像变更时按改动范围构建和测试对应项目。
5. 在独立变更中记录验证结果。只更新摘要而不更新文档表格，或保留可读性与固定性不一致的引用，不应合入。

`deploy/direct/compose.yml` 中的 NexusAuth 自身镜像不提供默认标签，必须通过 `NEXUSAUTH_HOST_IMAGE`、`NEXUSAUTH_WORKBENCH_API_IMAGE`、`NEXUSAUTH_WORKBENCH_DASHBOARD_IMAGE` 显式提供固定版本或摘要引用；生产发布优先使用摘要验证后的镜像坐标。
