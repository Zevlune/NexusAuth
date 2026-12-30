# 容器镜像发布与验证

三个手动发布工作流只接受 `Zevlune/NexusAuth` 的 `main`，镜像标签必须尚未使用，最长 128 个字符。支持正式版 `X.Y.Z`、候选版 `X.Y.Z-rc` 和带修订号的候选版 `X.Y.Z-rc-N`。前三段数字不能有前导零，`rc` 必须小写，`N` 为 1～4 位数字。

例如，修复候选版的问题时，可从 `2.0.0-rc-110` 升到 `2.0.0-rc-111`，正式发布时再使用 `2.0.0`。

发布前会运行完整 PR CI，包括分别构建 Host 和 Workbench API 测试镜像，核对其中的 .NET 和 ASP.NET Core 运行时版本。检查通过后，发布工作流单独构建一次目标候选镜像，并扫描其高危和严重漏洞。任何检查失败都会终止后续发布。

仓库管理员须先配置 GitHub 环境 `image-release`，将部署分支限制为 `main`，并仅在该环境中配置 `DOCKERHUB_USERNAME` 和 `DOCKERHUB_TOKEN`。删除同名仓库级和组织级发布密钥，防止其他分支绕过环境限制。环境未配置前不得启用发布；仓库保护规则还应限制谁能修改 `main` 和发布工作流。

工作流在 runner 本地构建并扫描目标镜像，导出 OCI 清单并按其摘要生成 GitHub 签名来源证明。工作流在本地验证该清单、复查用户输入的版本标签尚不存在后，仅使用该版本标签向 Docker Hub 直接推送一次；推送后仅以只读方式验证版本标签指向该摘要。当前流程不创建 candidate 标签；历史 candidate 标签不会自动清理，不能将其视为发布版本。Docker Hub 必须额外启用适用于版本标签的不可变标签策略并限制镜像推送权限，避免其他并发发布者在检查后覆盖标签。验证失败时停止部署并排查，不忽略错误。

## 镜像构建与覆盖率采集

在 **Actions** 选择项目对应的工作流。入口会自动传入 `target`，你只需填写版本号；只有 Host 提供 `coverage` 开关，默认关闭。

```mermaid
flowchart TD
    A["打开 GitHub Actions"] --> Project{"要构建哪个项目？"}
    Project --> H["Host"]
    Project --> W["Workbench API"]
    Project --> D["Dashboard"]
    H -->|target: host| R["nexus-auth-release.yml"]
    W -->|target: api| R
    D -->|target: dashboard| R
    R --> V{"main、版本号和目标配置有效？"}
    V -->|否| Stop(["停止发布"])
    V -->|是| RunCI["执行共享 PR CI<br/>验证两个后端及其他检查"]
    RunCI --> CiCheck{"CI 检查是否通过？"}
    CiCheck -->|否| Stop
    CiCheck -->|是| T{"target 的值是什么？"}
    T -->|host| HF["GitHub Actions variable<br/>HOST_DOCKERFILE"]
    T -->|api| WF["GitHub Actions variable<br/>WORKBENCH_API_DOCKERFILE"]
    T -->|dashboard| DF["仓库中的 Dashboard Dockerfile"]
    HF --> HS["核对摘要；run 步骤直接内联创建 start.sh<br/>传入 coverage 构建参数"]
    WF --> WS["核对 API Dockerfile 摘要"]
    HS --> B["只构建本次选中的发布镜像"]
    WS --> B
    DF --> B
    B --> Scan["执行漏洞扫描、签名与验证"]
    Scan --> ScanCheck{"扫描与签名验证是否通过？"}
    ScanCheck -->|否| Stop
    ScanCheck -->|是| P["向 Docker Hub 推送一次版本标签"]
```

[共享发布工作流](../.github/workflows/nexus-auth-release.yml)负责构建和推送。下面的采集流程从**部署并启动 Host 容器后**开始。[PR CI](../.github/workflows/pr-ci.yml) 构建 Host 测试镜像时固定使用 `coverage=false`，不会采集部署环境的业务覆盖率。

### Host 运行时覆盖率

```mermaid
flowchart TD
    Boot["Host 容器执行 /app/start.sh"] --> Flag{"COVERAGE 为 true？"}
    Flag -->|否| App["直接启动 NexusAuth.Host.dll · 8080<br/>不启动 Sidecar 或 dotnet-coverage"]
    Flag -->|是| Check{"Sidecar DLL 存在？"}
    Check -->|否| Fail(["启动失败，查看容器日志"])
    Check -->|是| Both["启动 Coverage.Sidecar.dll · 6200<br/>dotnet-coverage collect --session-id $SERVICEUK<br/>启动 NexusAuth.Host.dll · 8080"]
    Both --> Ready{"SERVICEUK 已设置、Host 已加入会话<br/>且 /coverage 可写？"}
    Ready -->|否| Fix["设置 SERVICEUK、补齐会话或目录权限后再采集"]
    Ready -->|是| Test["向 Host 发送业务测试请求"]
    Test --> Trigger["采集客户端向 Sidecar 发送 POST /coverage<br/>JSON serviceUk 与 SERVICEUK 一致"]
    Trigger --> Snap["dotnet-coverage snapshot<br/>写入 /coverage/snapshots/coverage-*.xml"]
    Snap --> Upload["Sidecar 将快照上传到请求指定的 uploadUrl"]
    Upload --> UploadCheck{"上传是否成功？"}
    UploadCheck -->|是| Done["返回结果，清理已上传的快照"]
    UploadCheck -->|否| Log["检查容器 stdout 日志及保留的失败快照"]
```

Host 的实际 Dockerfile 从 GitHub Actions variable `HOST_DOCKERFILE` 获取，仓库中的 [Host Dockerfile](../src/NexusAuth.Host/Dockerfile) 只作底稿。Host 镜像中的 `COVERAGE` 来自构建参数 `coverage`，默认值为 `false`。CI 在构建 Host 镜像前通过 `run` 步骤直接内联创建 `start.sh`，不使用仓库脚本模板；实际 Dockerfile 将该构建上下文文件复制到镜像的 `/app/start.sh` 并作为入口。`COVERAGE=false` 或未设置时，启动脚本直接运行 `NexusAuth.Host.dll`，不启动 Sidecar，也不启动 `dotnet-coverage collect`。`COVERAGE=true` 时，Sidecar 与 Host 必须在同一容器内，启动脚本执行 `dotnet-coverage collect` 启动 Host，`SERVICEUK` 由容器运行时环境传入并作为非空的 `--session-id`，采集使用 Cobertura 格式：

```sh
dotnet-coverage collect \
  --session-id "$SERVICEUK" \
  --output /coverage/coverage.cobertura.xml \
  --output-format cobertura \
  -- dotnet NexusAuth.Host.dll --urls "http://+:8080"
```

- **会话与路径**：`collect --session-id` 和 Sidecar `POST /coverage` 请求 JSON 中的 `serviceUk` 必须与运行时传入的 `SERVICEUK` 一致。`collect` 的最终 Cobertura 默认写入 `/coverage/coverage.cobertura.xml`，会话结束时落盘；内联脚本可通过 `DOTNET_COVERAGE_DIR`、`DOTNET_COVERAGE_OUTPUT` 调整目录和文件名。Sidecar 快照固定写入 `/coverage/snapshots/coverage-<timestamp>-<guid>.xml`，上传成功后删除，失败时保留。
- **Sidecar 请求模型**：当前镜像中的 Sidecar 只消费 `uploadUrl`、`serviceUk`、`env`、`reportType` 和 `timeoutSeconds`。`uploadUrl` 必须是 HTTP 或 HTTPS 绝对地址，`uploadUrl`、`serviceUk`、`env` 必填；`reportType` 可选，支持 `Full`、`Incremental`、`Auto`，默认 `Full`；`timeoutSeconds` 可选，默认 `120`，必须大于 `0`。`issueKey`、`buildSha` 不在请求模型中，JSON 中即使传入也会被忽略，不会加入 multipart 上传。Sidecar 实际上传 `file`、`serviceUk`、`reportType`、`env` 和 `fileName`。
- **持久化与日志**：容器重建后仍需保留最终 Cobertura 和失败快照时，将可写持久卷挂载到 `/coverage`，并允许容器应用用户（默认 UID/GID `1654:1654`）写入。Sidecar 日志只输出到容器 stdout（例如用 `docker logs` 查看），不会写入 `/coverage/logs` 或生成日志文件。
- **检查进程**：Sidecar 默认路径为 `/opt/coverage-sidecar/Coverage.Sidecar.dll`，可用 `SIDECAR_DLL` 覆盖。容器内 `GET http://127.0.0.1:6200/health` 返回 `200` 只说明 Sidecar 可访问，不校验采集会话或上传目标。
- **触发与排查**：业务测试完成后，从能访问 Sidecar 的采集客户端向 `6200` 端口的 `POST /coverage` 发送 JSON；上传由 Sidecar 执行，GitHub Actions 不会自动发起该请求。收到 `400` 时检查必填字段、`timeoutSeconds` 和 `uploadUrl`，`409` 表示已有快照正在执行；收到 `502` 时查看容器 stdout 日志，并核对 `COVERAGE=true`、`SERVICEUK` 与请求的 `serviceUk`。出现 `Permission denied` 时，检查 `/coverage` 挂载目录是否允许应用用户写入。失败快照保留在 `/coverage/snapshots`，容器内可用 `find /coverage/snapshots -type f -name 'coverage-*.xml'` 查找；上传成功后文件会被清理。

## 配置 Dockerfile

三个手动发布入口按 `target` 选择 Dockerfile：

| `target` | Dockerfile 来源 |
| --- | --- |
| `host` | GitHub Actions variable `HOST_DOCKERFILE` |
| `api` | GitHub Actions variable `WORKBENCH_API_DOCKERFILE` |
| `dashboard` | 仓库的 [Dashboard Dockerfile](../admin/src/NexusAuth.Workbench.Dashboard/Dockerfile) |

仓库中的 [Host Dockerfile](../src/NexusAuth.Host/Dockerfile) 和 [Workbench API Dockerfile](../admin/src/NexusAuth.Workbench.Api/Dockerfile) 只作底稿。Host 和 API 的实际 Dockerfile 分别从 GitHub Actions variable `HOST_DOCKERFILE` 和 `WORKBENCH_API_DOCKERFILE` 获取，CI 不会在变量缺失时回退使用仓库文件。在仓库的 `Settings → Secrets and variables → Actions → Variables` 中配置 `HOST_DOCKERFILE` 和 `WORKBENCH_API_DOCKERFILE`，值为对应 Dockerfile 全文，保留换行，不要加外层引号、代码围栏或 Base64 编码。单个变量上限为 48 KB；变量仅限可信人员维护，内容中不要放密钥。

- **失败与阻断**：变量未设置、为空或只有空白字符时，对应的 `host` 或 `api` 手动发布会在 `validate` 阶段提前停止。所有发布共用 PR CI 检查 Host 和 Workbench API 两个后端镜像，任一变量缺失都会阻止 Host、API 和 Dashboard 发布。
- **基础镜像版本**：在两个后端的 Actions 变量里，`FROM` 可以只写版本标签，无需手填 `@sha256:…`。例如 SDK 用 `mcr.microsoft.com/dotnet/sdk:10.0.405`，Host 运行镜像用 `18790997531/dotnet-runtime-coverage:10.0-rc1`。Workbench API 的 ASP.NET 运行镜像须指定完整补丁版本，如 `mcr.microsoft.com/dotnet/aspnet:10.0.16`，CI 会核对容器实际安装的版本。
- **构建约定**：两个后端都使用非 root 用户。仅 Host 保留 `coverage` 构建参数、`/app/start.sh` 和 `/app/deploy.toml`；API 使用正常的 `dotnet` 入口。CI 自动计算变量中 Dockerfile 全文的摘要，发布时若变量内容发生变化则停止。这个校验只检查文件内容，不能防止同一标签被上游改指另一份镜像。
- **恢复与重新运行**：变量丢失或摘要不一致时，用对应的 [Host 底稿](../src/NexusAuth.Host/Dockerfile) 或 [Workbench API 底稿](../admin/src/NexusAuth.Workbench.Api/Dockerfile) 全文恢复变量，保存后重新运行失败的工作流。更新变量后重新运行对应的发布工作流（包含 PR CI），再部署新镜像；现有容器不会自动更新。

## 验证发布镜像

部署时记录已审核工作流输出的镜像摘要，并在拉取前以该摘要验证来源。以下示例中的摘要和提交值必须替换为实际发布记录中的值。验证者需要能访问对应 GitHub 仓库的制品证明，以及 Docker Hub 镜像。

```sh
docker login
gh auth login
image=18790997531/nexusauth
digest=sha256:REPLACE_WITH_RELEASE_DIGEST
commit=REPLACE_WITH_MAIN_COMMIT
gh attestation verify "oci://docker.io/$image@$digest" \
  --repo Zevlune/NexusAuth \
  --signer-workflow Zevlune/NexusAuth/.github/workflows/nexus-auth-release.yml \
  --source-ref refs/heads/main --source-digest "$commit"
docker pull "docker.io/$image@$digest"
```

Workbench API 和 Dashboard 使用各自镜像名及其发布记录中的摘要。不要只凭标签或签名存在判断成功，验证命令必须返回成功。仓库访问、身份验证或证明不可用时按验证失败处理。

仓库中的 Host 和 Workbench API 底稿仍用版本标签和摘要固定基础镜像。需要复现相同构建输入时，可在 Actions 变量中保留这类引用；升级时一起更新标签和摘要。无论基础镜像如何引用，发布流程都会自动为最终镜像生成并验证来源证明。
