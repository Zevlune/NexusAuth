"""仅从 GitHub Actions 变量生成 Host 构建使用的临时 Dockerfile。"""

import hashlib
import os
import re
from pathlib import Path


content = os.environ.get('HOST_DOCKERFILE', '')
if not content.strip():
    raise SystemExit('::error::仓库变量 HOST_DOCKERFILE 未设置或内容为空，请在 Actions Variables 中填写完整的 Dockerfile。')

# 按原文写入，保留 $APP_UID、${coverage}、反斜杠续行等 Dockerfile 语法。
content = content.replace('\r\n', '\n').replace('\r', '\n')
images = re.findall(r'(?im)^[ \t]*FROM[ \t]+(?:--platform=\S+[ \t]+)?(\S+)', content)
if not images or any(not re.search(r'@sha256:[0-9a-f]{64}$', image) for image in images):
    raise SystemExit('vars.HOST_DOCKERFILE: 请提供完整的 Host Dockerfile，并为每个 FROM 镜像固定 sha256 摘要。')

data = content.encode('utf-8')
digest = hashlib.sha256(data).hexdigest()
print(f'Host Dockerfile: vars.HOST_DOCKERFILE, sha256:{digest}')
# 正式发布必须使用前置 CI 检查过的内容；摘要缺失时也应停止。
if 'EXPECTED_SHA256' in os.environ and digest != os.environ['EXPECTED_SHA256']:
    raise SystemExit('Host Dockerfile 与 CI 检查时不一致，请重新运行发布流程。')

path = Path(os.environ['RUNNER_TEMP']) / 'NexusAuth.Host.Dockerfile'
path.write_bytes(data)
with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='utf-8') as outputs:
    print(f'file={path}', file=outputs)
    print(f'sha256={digest}', file=outputs)
