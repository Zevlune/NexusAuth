"""按发布目标从独立的 Actions 变量生成后端 Dockerfile。"""

import argparse
import hashlib
import os
import re
from pathlib import Path


targets = {
    'host': ('HOST_DOCKERFILE', 'NexusAuth.Host.Dockerfile'),
    'api': ('WORKBENCH_API_DOCKERFILE', 'NexusAuth.Workbench.Api.Dockerfile'),
}

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('target', choices=targets)
target = parser.parse_args().target
variable, filename = targets[target]
content = os.environ.get(variable, '')
if not content.strip():
    raise SystemExit(f'::error::仓库变量 {variable} 未设置或内容为空，请在 Actions Variables 中填写完整的 Dockerfile。')

# 按原文写入，保留 $APP_UID、${coverage}、反斜杠续行等 Dockerfile 语法。
content = content.replace('\r\n', '\n').replace('\r', '\n')
images = re.findall(r'(?im)^[ \t]*FROM[ \t]+(?:--platform=\S+[ \t]+)?(\S+)', content)
if not images:
    raise SystemExit(f'vars.{variable}: 请提供包含 FROM 的完整 Dockerfile。')

# 只在最后一个路径段解析标签，避免把镜像仓库端口当成版本号。
aspnet_version = None
for image in images:
    reference, separator, digest = image.partition('@')
    if separator and not re.fullmatch(r'sha256:[0-9a-f]{64}', digest):
        raise SystemExit(f'vars.{variable}: FROM 镜像摘要格式错误，请修正摘要或只填写版本标签。')

    name, colon, tag = reference.rsplit('/', 1)[-1].partition(':')
    if not name or (colon and not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}', tag)):
        raise SystemExit(f'vars.{variable}: FROM 镜像名称或标签格式无效。')
    if not digest and (not tag or tag.lower() == 'latest'):
        raise SystemExit(f'vars.{variable}: FROM 请指定明确的版本标签，例如 10.0.405，或提供完整摘要。')

    if target == 'api' and reference.startswith('mcr.microsoft.com/dotnet/aspnet:'):
        if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', tag) or aspnet_version is not None:
            raise SystemExit(f'vars.{variable}: 请指定唯一的 ASP.NET 运行时补丁版本，例如 10.0.16。')
        aspnet_version = tag

# API 需要用完整补丁号核对容器中实际安装的运行时，与是否固定镜像摘要无关。
if target == 'api' and aspnet_version is None:
    raise SystemExit(f'vars.{variable}: 请指定 ASP.NET 运行镜像，例如 mcr.microsoft.com/dotnet/aspnet:10.0.16。')

data = content.encode('utf-8')
digest = hashlib.sha256(data).hexdigest()
print(f'{target} Dockerfile: vars.{variable}, sha256:{digest}')
# 正式发布必须使用前置 CI 检查过的内容；摘要缺失时也应停止。
if 'EXPECTED_SHA256' in os.environ and digest != os.environ['EXPECTED_SHA256']:
    raise SystemExit(f'{variable} 与 CI 检查时不一致，请重新运行发布流程。')

path = Path(os.environ['RUNNER_TEMP']) / filename
path.write_bytes(data)
with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='utf-8') as outputs:
    print(f'file={path}', file=outputs)
    print(f'sha256={digest}', file=outputs)
    if aspnet_version:
        print(f'aspnet_version={aspnet_version}', file=outputs)
