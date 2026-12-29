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
if not images or any(not re.search(r'@sha256:[0-9a-f]{64}$', image) for image in images):
    raise SystemExit(f'vars.{variable}: 请提供完整的 Dockerfile，并为每个 FROM 镜像固定 sha256 摘要。')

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
