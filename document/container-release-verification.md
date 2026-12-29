# 容器镜像发布与验证

三个手动发布工作流只接受 `Zevlune/NexusAuth` 的 `main`，并要求输入尚不存在的版本标签，例如 `1.2.3` 或 `1.2.3-rc1`。`latest` 和其他可变标签不允许用于这些工作流。发布前会运行完整 PR CI，包括分别构建 Host 和 Workbench API 测试镜像，核对其中的 .NET 和 ASP.NET Core 运行时版本。检查通过后，发布工作流单独构建一次目标候选镜像，并扫描其高危和严重漏洞。任何检查失败都会终止后续发布。

仓库管理员须先配置 GitHub 环境 `image-release`，将部署分支限制为 `main`，并仅在该环境中配置 `DOCKERHUB_USERNAME` 和 `DOCKERHUB_TOKEN`。删除同名仓库级和组织级发布密钥，防止其他分支绕过环境限制。环境未配置前不得启用发布；仓库保护规则还应限制谁能修改 `main` 和发布工作流。

工作流在 runner 本地构建并扫描目标镜像，导出 OCI 清单并按其摘要生成 GitHub 签名来源证明。工作流在本地验证该清单、复查用户输入的版本标签尚不存在后，仅使用该版本标签向 Docker Hub 直接推送一次；推送后仅以只读方式验证版本标签指向该摘要。当前流程不创建 candidate 标签；历史 candidate 标签不会自动清理，不能将其视为发布版本。Docker Hub 必须额外启用适用于版本标签的不可变标签策略并限制镜像推送权限，避免其他并发发布者在检查后覆盖标签。验证失败时停止部署并排查，不忽略错误。

## 配置 Host Dockerfile

`HOST_DOCKERFILE` 是 Host CI 构建的唯一 Dockerfile 来源。Host 的 [仓库 Dockerfile](../src/NexusAuth.Host/Dockerfile) 只作为配置变量时的底稿和本地 Compose 的构建输入，Host CI 不会在变量缺失时回退使用该文件。

在仓库的 `Settings → Secrets and variables → Actions → Variables` 中配置 `HOST_DOCKERFILE`。首次配置时点 `New repository variable`，将仓库 Dockerfile 全文粘贴到 Value，保留换行，不要在外层加引号、代码围栏或 Base64 编码。单个变量上限为 48 KB。变量可改变构建时执行的命令，仅限可信人员维护，内容中不要放密钥。

- **失败行为**：变量未设置、为空或只有空白字符时，手动发布 Host 会在 `validate` 阶段中止。共享 PR CI 会在 `Prepare Host Dockerfile` 步骤报错，阻止 Host 构建。三个镜像发布流程都依赖这项检查，因此 API 和 Dashboard 发布也会被阻止。
- **生效范围**：修改仓库底稿不会同步到变量。Workbench API 和 Dashboard 仍使用各自的仓库 Dockerfile。
- **构建约定**：为每个 `FROM` 指定带 SHA-256 摘要的基础镜像。保留非 root 用户、`coverage` 构建参数、`/app/start.sh` 入口和 `/app/deploy.toml`。
- **验证和部署**：查看 `Prepare Host Dockerfile` 步骤中的来源和文件摘要。手动发布时，如果发布任务拿到的 Dockerfile 与前置检查的摘要不一致，发布会停止。更新变量后需重新构建、发布并部署 Host，现有容器才会使用新配置。
- **恢复与重新运行**：按上述配置步骤，用[仓库底稿](../src/NexusAuth.Host/Dockerfile)全文恢复 `HOST_DOCKERFILE`，保存后重新运行失败的工作流。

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

Host 与 Workbench API 的构建镜像和运行镜像使用带版本标签的 SHA-256 摘要固定。当前 AMD64 配置分别声明 SDK `10.0.405` 及 ASP.NET Core / .NET `10.0.16`。维护者更新时，应从官方注册表核对目标平台镜像清单、镜像配置中的版本和摘要，一起更新版本标签及摘要，在隔离环境执行构建、集成测试和漏洞扫描。后续安全补丁按同样流程更新，不能让浮动标签自动改变构建输入。
