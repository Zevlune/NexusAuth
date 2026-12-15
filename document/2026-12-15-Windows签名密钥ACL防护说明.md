# Windows 签名私钥 ACL 防护说明

本文记录 #106 的实现边界和 Windows 验收口径。本次只调整 JWT 签名密钥源及其测试，不修改 Unix 文件权限语义、不读取本机真实密钥、不访问网络，也没有修改 DI、数据库或邮件服务。

## 适用范围

受保护的文件：

- `RsaKeyFile` 签名密钥 JSON，包括自动生成的开发密钥；
- 含私钥的 `Certificate` / PFX / P12 签名证书。

不含私钥的公钥证书 `.cer` 不受私钥 ACL 检查影响。

Unix 行为保持不变：自动创建的新密钥文件仍设置为 `UserRead | UserWrite`（`0600`），加载已有密钥时不额外改写其权限。

## Windows 身份与最小 ACL

服务身份取自 Host 进程当前的 Windows 身份令牌（`WindowsIdentity.GetCurrent().User`），不新增配置项。以 LocalService、NetworkService、gMSA 或应用池身份运行时，该 SID 就是对应服务账号的 SID。

新建密钥文件（仅自动生成开发密钥或证书时）使用以下显式 DACL：

| 身份 | SID | 文件权限 | 目录权限 |
| --- | --- | --- | --- |
| 当前服务身份 | 进程当前用户 SID | `Modify` | `Modify` |
| LocalSystem | `S-1-5-18` | `FullControl` | `FullControl` |
| 内置 Administrators | `S-1-5-32-544` | `FullControl` | `FullControl` |

其他主体不授予 Allow ACE。目录 ACE 使用 `ContainerInherit | ObjectInherit`，文件 ACE 不使用继承。目录和文件都会启用 DACL 保护（禁止继承父级权限）。所有者必须是上述三个身份之一。

自动生成新密钥时，顺序为：

1. 目标目录不存在时，以显式最小 DACL 创建目标目录；目标目录已存在时只读校验，不修改其 ACL；
2. 目标目录通过后创建空密钥文件；
3. 将文件 DACL 设为上述最小集合；
4. 写入密钥内容；
5. 重新校验目录和文件 ACL。

这一步只发生在缺少文件且 `CreateIfMissing` 允许的开发生成路径。空文件阶段不包含密钥内容；已存在的目录和任何已有密钥都不会被自动改写。

## 已有密钥的只读检查

加载已有 RSA 密钥文件或含私钥的证书时，会同时检查目标目录和文件：

- DACL 必须处于保护状态，不能包含继承 ACE；
- 所有者必须是服务身份、LocalSystem 或内置 Administrators；
- 只允许上述三个身份的 Allow ACE；
- 服务身份必须具有读取权限；
- Administrators 和 LocalSystem 必须具有 `FullControl`；
- 不接受显式 Deny ACE 或其他继承规则，避免形成难以审计的复合授权。

检查失败时启动失败，异常信息包含路径、服务 SID、允许的 SID、具体问题和 `icacls` 修复提示。程序不会自动修改已有目录或已有密钥的 ACL。

建议在隔离的部署账号或管理员会话中执行修复。下面示例中的 `DOMAIN\svc-nexusauth` 必须替换为实际服务账号；不要读取或回显真实密钥内容：

```powershell
$path = 'C:\ProgramData\NexusAuth\signing'
$account = New-Object System.Security.Principal.NTAccount 'DOMAIN\svc-nexusauth'
$service = $account.Translate([System.Security.Principal.SecurityIdentifier])
$system = New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-18'
$admins = New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-32-544'

$acl = New-Object System.Security.AccessControl.DirectorySecurity
$acl.SetAccessRuleProtection($true, $false)
$inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
$acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
    $service, 'Modify', $inherit, 'None', 'Allow'))
$acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
    $system, 'FullControl', $inherit, 'None', 'Allow'))
$acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
    $admins, 'FullControl', $inherit, 'None', 'Allow'))
Set-Acl -LiteralPath $path -AclObject $acl
```

对既有密钥文件，用 `FileSecurity`、`InheritanceFlags.None` 和相同三个身份设置文件 DACL。若旧文件的 Owner 不在允许集合中，管理员还需通过 `takeown` 或 `Set-Acl` 明确调整所有者，再重新启动 Host。

## 验证设计与当前结果

新增测试分为三层：

1. 跨平台策略测试：验证新建 ACL 仅包含服务身份、LocalSystem 和 Administrators；验证继承、显式 Deny、未知主体、非受信 Owner、缺少服务读权限及缺少管理员 `FullControl` 都会报错；验证诊断不会声称修改已有 ACL。
2. Unix 回归：在临时目录写入虚构字节和虚构临时 RSA 密钥，验证新文件为 `0600`，已有文件权限在加载后保持不变。
3. Windows 集成测试（仅在 Windows 执行）：
   - 在临时目录创建虚构密钥，验证当前服务身份可读、目录和文件 DACL 已保护，且不含 Builtin Users、Everyone、Authenticated Users 等低权限 Allow ACE；
   - 对故意设置宽 ACL 的临时文件执行加载，验证给出明确诊断且加载前后的 SDDL 完全一致；
   - 对故意设置宽 ACL 的已有目录尝试生成新密钥，验证目录 SDDL 保持不变且不会创建密钥文件。

当前开发环境为 macOS，因此三个 Windows 专用测试在本地显示为跳过；未对真实 Windows 账号或真实密钥执行运行验证。在隔离 Windows 环境验证时，可另用受控低权限测试账号尝试读取临时虚构密钥，预期返回拒绝访问，并在测试后删除临时目录。

## 运行方式

```bash
dotnet test tests/NexusAuth.Host.IntegrationTests/NexusAuth.Host.IntegrationTests.csproj \
  --filter 'FullyQualifiedName~TokenSigningKeyAclTests|FullyQualifiedName~TokenSigningProviderTests'
```

Windows 主机上应无跳过项通过；非 Windows 主机上 Windows ACL 三项明确跳过，其余策略、Unix 与签名源测试必须通过。
