import hashlib
import json
import os
import posixpath
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / '.github/workflows/nexus-auth-release.yml'
WORKFLOWS = (
    ROOT / '.github/workflows/pr-ci.yml',
    WORKFLOW,
)
BASH = (
    'C:/Program Files/Git/bin/bash.exe'
    if Path('C:/Program Files/Git/bin/bash.exe').exists()
    else shutil.which('bash')
)


def step_script(start: str, end: str | None = None, workflow: Path = WORKFLOW) -> str:
    workflow = workflow.read_text(encoding='utf-8')
    step = workflow.split(start, 1)[1]
    if end:
        step = step.split(end, 1)[0]
    return textwrap.dedent(step.split('        run: |\n', 1)[1])


def start_script_generation_step(workflow: Path) -> str:
    end = (
        '      - name: Build and verify Host image'
        if workflow.name == 'pr-ci.yml'
        else '      - name: Build image for scanning'
    )
    return step_script(
        '      - name: Generate Host runtime startup script\n',
        end,
        workflow,
    )


def inline_start_script(workflow: Path) -> str:
    step = start_script_generation_step(workflow)
    match = re.search(
        r"(?ms)^[ \t]*cat\s*>\s*start\.sh\s*<<[ \t]*"
        r"(?P<quote>['\"]?)(?P<delimiter>[A-Za-z_][A-Za-z0-9_]*)(?P=quote)[ \t]*\n"
        r"(?P<body>.*?)^(?P=delimiter)[ \t]*$",
        step,
    )
    if not match:
        raise AssertionError(
            f'{workflow.name} must generate start.sh directly with cat and a heredoc'
        )
    return textwrap.dedent(match.group('body'))


def generate_start_script(workflow: Path, destination: Path) -> str:
    expected = inline_start_script(workflow)
    command = start_script_generation_step(workflow)
    destination.mkdir(parents=True, exist_ok=True)
    subprocess.run([BASH, '-ec', command], cwd=destination, check=True, timeout=10)
    generated = (destination / 'start.sh').read_text(encoding='utf-8')
    if generated != expected:
        raise AssertionError(
            f'{workflow.name} generation step did not write its inline heredoc to start.sh'
        )
    return generated


def dockerfile_instructions(text: str) -> list[str]:
    instructions = []
    current = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith('#'):
            continue
        if line.endswith('\\'):
            current.append(line[:-1].rstrip())
            continue
        current.append(line)
        instructions.append(' '.join(current))
        current = []
    if current:
        instructions.append(' '.join(current))
    return instructions


def expand_docker_variables(value: str, variables: dict[str, str]) -> str:
    def replace(match: re.Match[str]) -> str:
        name = match.group(1) or match.group(2)
        return variables.get(name, match.group(0))

    return re.sub(r'\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)', replace, value)


def host_runtime_image(build_args: dict[str, str] | None = None) -> dict[str, object]:
    instructions = dockerfile_instructions(
        (ROOT / 'src/NexusAuth.Host/Dockerfile').read_text(encoding='utf-8')
    )
    final_stage = max(
        index
        for index, instruction in enumerate(instructions)
        if instruction.split(None, 1)[0].upper() == 'FROM'
    )
    arguments = {}
    environment = {}
    copies = {}
    workdir = '/'
    entrypoint = []
    build_args = build_args or {}

    for instruction in instructions[final_stage + 1:]:
        parts = instruction.split(None, 1)
        operation = parts[0].upper()
        remainder = parts[1] if len(parts) > 1 else ''
        if operation == 'ARG':
            for token in shlex.split(remainder):
                name, separator, default = token.partition('=')
                arguments[name] = build_args.get(name, default if separator else '')
        elif operation == 'ENV':
            tokens = shlex.split(remainder)
            variables = arguments | environment
            if tokens and '=' not in tokens[0]:
                environment[tokens[0]] = expand_docker_variables(' '.join(tokens[1:]), variables)
            else:
                for token in tokens:
                    name, _, value = token.partition('=')
                    environment[name] = expand_docker_variables(value, variables)
        elif operation == 'WORKDIR':
            workdir = (
                remainder
                if remainder.startswith('/')
                else posixpath.normpath(posixpath.join(workdir, remainder))
            )
        elif operation == 'COPY':
            tokens = [token for token in shlex.split(remainder) if not token.startswith('--')]
            sources, destination = tokens[:-1], tokens[-1]
            if not destination.startswith('/'):
                destination = posixpath.join(workdir, destination)
            if len(sources) > 1 or destination.endswith('/'):
                for source in sources:
                    target = posixpath.join(destination, posixpath.basename(source))
                    copies[posixpath.normpath(target)] = source
            else:
                copies[posixpath.normpath(destination)] = sources[0]
        elif operation == 'ENTRYPOINT':
            entrypoint = json.loads(remainder) if remainder.startswith('[') else ['/bin/sh', '-c', remainder]
            if entrypoint and not entrypoint[0].startswith('/') and '/' in entrypoint[0]:
                entrypoint[0] = posixpath.normpath(posixpath.join(workdir, entrypoint[0]))

    return {
        'entrypoint': entrypoint,
        'environment': environment,
        'copies': copies,
        'workdir': workdir,
    }


def workflow_step_block(workflow: str, name: str) -> str:
    marker = f'      - name: {name}\n'
    block = workflow.split(marker, 1)[1]
    return marker + block.split('\n      - ', 1)[0]


def option_values(arguments: list[str], option: str) -> list[str]:
    values = []
    for index, argument in enumerate(arguments):
        if argument == option:
            if index + 1 < len(arguments):
                values.append(arguments[index + 1])
        elif argument.startswith(option + '='):
            values.append(argument.split('=', 1)[1])
    return values


def host_image_configuration(coverage: str, mutation: str | None = None) -> dict[str, object]:
    image = host_runtime_image({'coverage': coverage})
    config = {
        'entrypoint': image['entrypoint'],
        'workdir': image['workdir'],
        'env': dict(image['environment']),
    }
    if mutation == 'entrypoint':
        config['entrypoint'] = ['/bin/sh']
    elif mutation == 'coverage':
        config['env']['COVERAGE'] = 'true' if coverage == 'false' else 'false'
    return config


MOCK_DOCKER = textwrap.dedent("""\
    import json
    import os
    import pathlib
    import subprocess
    import sys

    args = sys.argv[1:]
    log = pathlib.Path(os.environ['MOCK_DOCKER_LOG'])
    with log.open('a', encoding='utf-8') as handle:
        handle.write(json.dumps(args) + '\\n')

    configs_path = pathlib.Path(os.environ['MOCK_IMAGE_CONFIGS'])
    configs = json.loads(configs_path.read_text(encoding='utf-8')) if configs_path.exists() else {}

    if args[:2] == ['image', 'inspect']:
        image = args[-1]
        if image not in configs:
            print(f'Unknown image: {image}', file=sys.stderr)
            raise SystemExit(86)
        config = configs[image]
        output_format = args[args.index('--format') + 1]
        if output_format == '{{json .Config.Entrypoint}}':
            print(json.dumps(config['entrypoint']))
        elif output_format == '{{.Config.WorkingDir}}':
            print(config['workdir'])
        elif output_format == '{{range .Config.Env}}{{println .}}{{end}}':
            for name, value in config['env'].items():
                print(f'{name}={value}')
        else:
            print(f'Unsupported inspect format: {output_format}', file=sys.stderr)
            raise SystemExit(64)
        raise SystemExit(0)

    if args[:1] == ['run']:
        if '--list-runtimes' in args:
            print('Microsoft.NETCore.App 10.0.0')
            print('Microsoft.AspNetCore.App 10.0.0')
            raise SystemExit(0)
        if '--entrypoint' in args and args[args.index('--entrypoint') + 1] == 'sh':
            script_option = args.index('-ec')
            image = args[script_option - 1]
            probe = args[script_option + 1]
            config = configs.get(image, {'env': {}})
            container_env = dict(config.get('env', {}))
            for index, argument in enumerate(args[:-1]):
                if argument in ('--env', '-e'):
                    name, _, value = args[index + 1].partition('=')
                    container_env[name] = value

            fs_root = pathlib.Path(os.environ['MOCK_FS_ROOT'])
            probe = (
                probe
                .replace('/app/', str(fs_root / 'app') + '/')
                .replace(
                    '/opt/coverage-sidecar/',
                    str(fs_root / 'opt/coverage-sidecar') + '/',
                )
                .replace('/usr/bin/env', str(fs_root / 'usr/bin/env'))
            )
            probe_env = os.environ.copy()
            probe_env.pop('SIDECAR_DLL', None)
            probe_env.update(container_env)
            paths = [os.environ['MOCK_ID_BIN']]
            if os.environ['MOCK_COVERAGE_TOOLS'] == '1':
                paths.append(os.environ['MOCK_COVERAGE_BIN'])
            paths.append(os.environ['MOCK_PROBE_BASE_PATH'])
            probe_env['PATH'] = os.pathsep.join(paths)
            result = subprocess.run(
                [os.environ['MOCK_BASH'], '-ec', probe],
                env=probe_env,
            )
            raise SystemExit(result.returncode)
""")


def create_docker_harness(
    root: Path,
    start_script: Path,
    *,
    coverage_tools: bool = True,
    sidecar: bool = True,
) -> tuple[dict[str, str], Path]:
    root.mkdir(parents=True)
    mock_bin = root / 'bin'
    mock_bin.mkdir()
    coverage_bin = root / 'coverage-bin'
    coverage_bin.mkdir()

    mock_script = root / 'mock_docker.py'
    mock_script.write_text(MOCK_DOCKER, encoding='utf-8')
    docker = mock_bin / 'docker'
    docker.write_text(
        '#!/bin/sh\nexec "$MOCK_PYTHON" "$MOCK_DOCKER_SCRIPT" "$@"\n',
        encoding='utf-8',
    )
    docker.chmod(0o755)
    identity = mock_bin / 'id'
    identity.write_text('#!/bin/sh\nprintf "1654\\n"\n', encoding='utf-8')
    identity.chmod(0o755)
    coverage_tool = coverage_bin / 'dotnet-coverage'
    coverage_tool.write_text('#!/bin/sh\nprintf "10.0.0\\n"\n', encoding='utf-8')
    coverage_tool.chmod(0o755)

    fs_root = root / 'image-root'
    app = fs_root / 'app'
    app.mkdir(parents=True)
    shutil.copyfile(start_script, app / 'start.sh')
    (app / 'start.sh').chmod(0o555)
    (app / 'NexusAuth.Host.dll').touch()
    (app / 'deploy.toml').touch()
    env_binary = fs_root / 'usr/bin/env'
    env_binary.parent.mkdir(parents=True)
    env_binary.write_text('#!/bin/sh\n', encoding='utf-8')
    env_binary.chmod(0o755)
    sidecar_path = fs_root / 'opt/coverage-sidecar/Coverage.Sidecar.dll'
    if sidecar:
        sidecar_path.parent.mkdir(parents=True)
        sidecar_path.touch()

    configs = root / 'image-configs.json'
    configs.write_text('{}', encoding='utf-8')
    probe_paths = [
        posixpath.dirname(BASH) if BASH else '',
        '/usr/bin',
        '/bin',
    ]
    env = os.environ | {
        'PATH': str(mock_bin) + os.pathsep + os.environ.get('PATH', ''),
        'MOCK_BASH': BASH or '',
        'MOCK_COVERAGE_BIN': str(coverage_bin),
        'MOCK_COVERAGE_TOOLS': '1' if coverage_tools else '0',
        'MOCK_DOCKER_LOG': str(root / 'docker.jsonl'),
        'MOCK_DOCKER_SCRIPT': str(mock_script),
        'MOCK_FS_ROOT': str(fs_root),
        'MOCK_ID_BIN': str(mock_bin),
        'MOCK_IMAGE_CONFIGS': str(configs),
        'MOCK_PROBE_BASE_PATH': os.pathsep.join(
            path for path in dict.fromkeys(probe_paths) if path
        ),
        'MOCK_PYTHON': sys.executable,
    }
    return env, configs


def run_docker_step(
    step: str,
    root: Path,
    start_script: Path,
    configs: dict[str, dict[str, object]],
    *,
    environment: dict[str, str] | None = None,
    coverage_tools: bool = True,
    sidecar: bool = True,
) -> tuple[subprocess.CompletedProcess[str], list[list[str]]]:
    env, configs_path = create_docker_harness(
        root,
        start_script,
        coverage_tools=coverage_tools,
        sidecar=sidecar,
    )
    configs_path.write_text(json.dumps(configs), encoding='utf-8')
    result = subprocess.run(
        [BASH, '-ec', step],
        cwd=root,
        env=env | (environment or {}),
        capture_output=True,
        text=True,
        errors='replace',
        timeout=5,
    )
    log = root / 'docker.jsonl'
    calls = []
    if log.exists():
        calls = [
            json.loads(line)
            for line in log.read_text(encoding='utf-8').splitlines()
        ]
    return result, calls


def evaluate_release_build_args(expression: str, *, target: str, coverage: bool) -> str:
    match = re.fullmatch(
        r"\$\{\{\s*inputs\.target == '([^']+)'\s*&&\s*"
        r"format\('coverage=\{0\}',\s*inputs\.coverage\)\s*\|\|\s*''\s*\}\}",
        expression.strip(),
    )
    if not match:
        raise AssertionError(f'Unexpected release build-args expression: {expression!r}')
    return f'coverage={str(coverage).lower()}' if target == match.group(1) else ''


class ReleaseHardeningTests(unittest.TestCase):
    def test_backend_dockerfiles_require_their_own_variable_and_release_digest(self) -> None:
        templates = {
            'HOST_DOCKERFILE': (ROOT / 'src/NexusAuth.Host/Dockerfile').read_text(encoding='utf-8'),
            'WORKBENCH_API_DOCKERFILE': (ROOT / 'admin/src/NexusAuth.Workbench.Api/Dockerfile').read_text(encoding='utf-8'),
        }
        with tempfile.TemporaryDirectory() as temp:
            files = []
            for target, variable in [('host', 'HOST_DOCKERFILE'), ('api', 'WORKBENCH_API_DOCKERFILE')]:
                with self.subTest(target=target):
                    files.append(self.check_backend_dockerfile(target, variable, templates, Path(temp)))
            self.assertEqual(len(set(files)), 2, 'Host and API must not overwrite each other')

    def check_backend_dockerfile(self, target, variable, templates, temp):
        prepare = ROOT / '.github/scripts/prepare-backend-dockerfile.py'
        template = templates[variable]
        # The runner must treat shell substitutions and Docker variables as literal text.
        custom = template + 'LABEL note="$(echo sentinel) $APP_UID ${coverage}"\n'
        output = temp / 'outputs'
        env = dict(os.environ, RUNNER_TEMP=str(temp), GITHUB_OUTPUT=str(output))
        env.update(templates)
        env.pop(variable)
        env.pop('EXPECTED_SHA256', None)
        existing = set(temp.iterdir()) | {output}

        def render(**settings):
            output.write_text('', encoding='utf-8')
            return subprocess.run(
                [sys.executable, str(prepare), target], cwd=ROOT, env=env | settings,
                capture_output=True, text=True, timeout=10,
            )

        def read_outputs():
            return dict(line.split('=', 1) for line in output.read_text().splitlines())

        # Even a matching release digest must not allow fallback to the tracked file.
        for settings in (
            {},
            {variable: ''},
            {variable: ' \t\r\n '},
            {'EXPECTED_SHA256': hashlib.sha256(template.encode()).hexdigest()},
        ):
            with self.subTest(settings=settings):
                result = render(**settings)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(variable, result.stderr)
                self.assertEqual(output.read_text(), '')
                self.assertEqual(set(temp.iterdir()), existing)

        result = render(**{variable: custom.replace('\n', '\r\n')})
        self.assertEqual(result.returncode, 0, result.stderr)
        values = read_outputs()
        self.assertEqual(Path(values['file']).read_bytes(), custom.encode())
        self.assertEqual(values['sha256'], hashlib.sha256(custom.encode()).hexdigest())
        self.assertNotIn('sentinel', result.stdout + result.stderr)
        if target == 'api':
            self.assertEqual(values.get('aspnet_version'), '10.0.16')

        digest = values['sha256']
        self.assertEqual(render(**{variable: custom}, EXPECTED_SHA256=digest).returncode, 0)
        for settings in (
            {variable: 'not a Dockerfile'},
            {variable: 'FROM unpinned:latest\n' + template},
            {variable: template, 'EXPECTED_SHA256': digest},
            {variable: custom, 'EXPECTED_SHA256': ''},
        ):
            self.assertNotEqual(render(**settings).returncode, 0)
            self.assertEqual(output.read_text(), '')

        without_digest = re.sub(r'@sha256:[0-9a-f]{64}', '', template)
        self.assertNotEqual(without_digest, template)
        result = render(**{variable: without_digest})
        self.assertEqual(result.returncode, 0, result.stderr)
        preview = read_outputs()
        preview_bytes = Path(preview['file']).read_bytes()
        self.assertEqual(preview_bytes, without_digest.encode())
        self.assertEqual(preview['sha256'], hashlib.sha256(without_digest.encode()).hexdigest())

        result = render(**{variable: without_digest}, EXPECTED_SHA256=preview['sha256'])
        self.assertEqual(result.returncode, 0, result.stderr)
        released = read_outputs()
        self.assertEqual(Path(released['file']).read_bytes(), preview_bytes)
        self.assertEqual(released['sha256'], preview['sha256'])
        if target == 'api':
            self.assertEqual(preview.get('aspnet_version'), '10.0.16')
            self.assertEqual(released.get('aspnet_version'), '10.0.16')

        for image in (
            'FROM mcr.microsoft.com/dotnet/sdk\n',
            'FROM registry:5000/path\n',
            'FROM mcr.microsoft.com/dotnet/aspnet:10.0.16@sha256:abc\n',
            'FROM mcr.microsoft.com/dotnet/aspnet:10.0.16@sha256:' + 'g' * 64 + '\n',
        ):
            with self.subTest(image=image):
                self.assertNotEqual(render(**{variable: image + template}).returncode, 0)
                self.assertEqual(output.read_text(), '')

        if target == 'api':
            for source in (template, without_digest):
                for version in ('10.0', '10'):
                    incomplete = source.replace(
                        'mcr.microsoft.com/dotnet/aspnet:10.0.16',
                        f'mcr.microsoft.com/dotnet/aspnet:{version}',
                    )
                    self.assertNotEqual(incomplete, source)
                    with self.subTest(version=version, pinned='@sha256:' in source):
                        self.assertNotEqual(render(**{variable: incomplete}).returncode, 0)
                        self.assertEqual(output.read_text(), '')
        return values['file']

    def test_actions_are_pinned_and_checks_precede_publish(self) -> None:
        workflows = list((ROOT / '.github/workflows').glob('*.yml'))
        for workflow in workflows:
            with self.subTest(workflow=workflow.name):
                for action in re.findall(r'(?m)^\s*(?:-\s*)?uses:\s*(\S+)', workflow.read_text(encoding='utf-8')):
                    if not action.startswith('./'):
                        self.assertRegex(action, r'@[0-9a-f]{40}$')
        release = WORKFLOW.read_text(encoding='utf-8')
        self.assertIn('uses: ./.github/workflows/pr-ci.yml', release)
        self.assertIn('needs: [validate, checks]', release)
        self.assertIn('environment: image-release', release)
        self.assertIn('permissions: {}', release)
        steps = ['Scan image', 'Export scanned image locally', 'Sign image provenance', 'Verify and push version once']
        positions = [release.index(f'      - name: {step}') for step in steps]
        self.assertEqual(positions, sorted(positions))
        self.assertIn('push-to-registry: false', release)
        self.assertNotRegex(release, r'(?m)^\s*push: true|imagetools create|candidate-')
        self.assertIn("exit-code: '1'", release)

    def test_manual_release_also_checks_backend_runtimes(self) -> None:
        ci = WORKFLOW.with_name('pr-ci.yml').read_text(encoding='utf-8')
        self.assertIn('  workflow_call:', ci)
        runtime_job = re.split(r'\n  [\w-]+:', ci.split('\n  backend-images:', 1)[1], maxsplit=1)[0]
        self.assertNotIn('github.event_name', runtime_job)
        self.assertIn('--list-runtimes', runtime_job)
        self.assertIn('Microsoft.NETCore.App $expected', runtime_job)
        self.assertIn('Microsoft.AspNetCore.App $expected', runtime_job)

    def test_host_startup_scripts_are_inline_and_check_mapped_config_permissions(self) -> None:
        for workflow_path in WORKFLOWS:
            relative = workflow_path.relative_to(ROOT)
            workflow = workflow_path.read_text(encoding='utf-8')
            with self.subTest(workflow=relative):
                generation = start_script_generation_step(workflow_path)
                self.assertNotRegex(
                    workflow,
                    r'(?m)^\s*(?:cp|install)\b[^\n]*\.github/scripts/host-start\.sh',
                )
                self.assertNotIn('.github/scripts/host-start.sh', generation)
                self.assertRegex(
                    generation,
                    r"(?m)^[ \t]*cat\s*>\s*start\.sh\s*<<[ \t]*"
                    r"['\"]?[A-Za-z_][A-Za-z0-9_]*['\"]?[ \t]*$",
                )
                self.assertIn('chmod 0555 start.sh', generation)

                inline = inline_start_script(workflow_path)
                for required in (
                    'dotnet-coverage collect',
                    'SERVICEUK',
                    'Coverage.Sidecar.dll',
                    'NexusAuth.Host.dll',
                ):
                    self.assertIn(required, inline)
                self.assertRegex(inline, r'\b6200\b')
                self.assertRegex(inline, r'\b8080\b')
                self.assertIn('check_config_readability()', inline)
                self.assertIn('"/app/appsettings.json"', inline)
                self.assertIn('"/app/appsettings.${environment_name}.json"', inline)
                self.assertIn('-e "$config"', inline)
                self.assertIn('! -r "$config"', inline)

        dockerfile = (ROOT / 'src/NexusAuth.Host/Dockerfile').read_text(encoding='utf-8')
        self.assertIn('RUN chmod 0555 /app/start.sh', dockerfile)
        self.assertIn('test -x /app/start.sh', dockerfile)
        self.assertIn('USER $APP_UID', dockerfile)

    @unittest.skipUnless(BASH, 'Bash is required to execute the generated start script')
    def test_host_image_entrypoint_uses_workflow_start_script_and_coverage_arg(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            for workflow in WORKFLOWS:
                with self.subTest(workflow=workflow.name):
                    destination = base / workflow.stem
                    destination.mkdir()
                    generated = generate_start_script(workflow, destination)
                    context_script = destination / 'start.sh'
                    self.assertTrue(context_script.stat().st_mode & 0o111)

                    for build_args, expected_coverage in (
                        ({}, 'false'),
                        ({'coverage': 'false'}, 'false'),
                        ({'coverage': 'true'}, 'true'),
                    ):
                        with self.subTest(workflow=workflow.name, build_args=build_args):
                            image = host_runtime_image(build_args)
                            self.assertEqual(image['entrypoint'], ['/app/start.sh'])
                            self.assertEqual(image['environment'].get('COVERAGE'), expected_coverage)
                            copied_source = image['copies'].get(image['entrypoint'][0])
                            self.assertEqual(copied_source, 'start.sh')
                            self.assertEqual((destination / copied_source).read_text(), generated)

            pr_script, release_script = (
                (base / workflow.stem / 'start.sh').read_bytes() for workflow in WORKFLOWS
            )
            self.assertEqual(pr_script, release_script, 'PR and release must generate identical start.sh')

    @unittest.skipUnless(BASH, 'Bash is required to execute the Host build step')
    def test_pr_ci_host_build_checks_coverage_entrypoint_and_runtime_dependencies(self) -> None:
        build_host = step_script(
            '      - name: Build and verify Host image\n',
            '      - name: Build and verify Workbench API image',
            WORKFLOW.with_name('pr-ci.yml'),
        )
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            generated_root = base / 'generated'
            generate_start_script(WORKFLOW.with_name('pr-ci.yml'), generated_root)
            generated_script = generated_root / 'start.sh'

            scenarios = (
                ('success', True, True, None, True, None),
                ('wrong-entrypoint', True, True, 'entrypoint', False, 'ENTRYPOINT'),
                ('wrong-coverage', True, True, 'coverage', False, 'COVERAGE'),
                ('missing-dotnet-coverage', False, True, None, False, None),
                ('missing-sidecar', True, False, None, False, None),
            )
            for (
                name,
                coverage_tools,
                sidecar,
                mutation,
                succeeds,
                expected_error,
            ) in scenarios:
                with self.subTest(case=name):
                    case_root = base / name
                    configs = {
                        'nexusauth-host:ci': host_image_configuration(
                            'false',
                            'coverage' if mutation == 'coverage' else None,
                        ),
                        'nexusauth-host:ci-coverage': host_image_configuration(
                            'true',
                            'entrypoint' if mutation == 'entrypoint' else None,
                        ),
                    }
                    host_file = case_root / 'Host.Dockerfile'
                    result, calls = run_docker_step(
                        build_host,
                        case_root,
                        generated_script,
                        configs,
                        environment={'HOST_FILE': str(host_file)},
                        coverage_tools=coverage_tools,
                        sidecar=sidecar,
                    )

                    if expected_error:
                        self.assertIn(expected_error, result.stderr)
                    if not succeeds:
                        self.assertNotEqual(result.returncode, 0)
                        continue

                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    builds = [call for call in calls if call[:1] == ['build']]
                    self.assertEqual(
                        [
                            (
                                option_values(call, '--build-arg'),
                                option_values(call, '-f'),
                                option_values(call, '-t'),
                            )
                            for call in builds
                        ],
                        [
                            (['coverage=false'], [str(host_file)], ['nexusauth-host:ci']),
                            (
                                ['coverage=true'],
                                [str(host_file)],
                                ['nexusauth-host:ci-coverage'],
                            ),
                        ],
                    )
                    probes = [
                        call for call in calls
                        if call[:1] == ['run']
                        and option_values(call, '--entrypoint') == ['sh']
                    ]
                    self.assertEqual(len(probes), 2)
                    self.assertCountEqual(
                        [
                            value
                            for call in probes
                            for value in option_values(call, '--env')
                        ],
                        ['REQUIRE_COVERAGE=false', 'REQUIRE_COVERAGE=true'],
                    )
                    self.assertTrue(any('--list-runtimes' in call for call in calls))

    def test_coverage_release_input_only_reaches_host_build(self) -> None:
        release = WORKFLOW.read_text(encoding='utf-8')
        release_input = re.search(
            r'(?ms)^      coverage:\n(?P<body>(?:        [^\n]*\n)+)',
            release,
        )
        self.assertIsNotNone(release_input)
        self.assertIn('required: false', release_input.group('body'))
        self.assertIn('default: false', release_input.group('body'))
        self.assertIn('type: boolean', release_input.group('body'))

        build_image = workflow_step_block(release, 'Build image for scanning')
        build_args = re.search(r'(?m)^\s*build-args:\s*(.+?)\s*$', build_image)
        self.assertIsNotNone(build_args)
        for target, coverage, expected in (
            ('host', True, 'coverage=true'),
            ('host', False, 'coverage=false'),
            ('api', True, ''),
            ('dashboard', True, ''),
        ):
            with self.subTest(target=target, coverage=coverage):
                self.assertEqual(
                    evaluate_release_build_args(
                        build_args.group(1),
                        target=target,
                        coverage=coverage,
                    ),
                    expected,
                )

        host_workflow = (ROOT / '.github/workflows/nexus-auth-docker-image.yml').read_text(
            encoding='utf-8'
        )
        host_input = re.search(
            r'(?ms)^      coverage:\n(?P<body>(?:        [^\n]*\n)+)',
            host_workflow,
        )
        self.assertIsNotNone(host_input)
        self.assertIn('default: false', host_input.group('body'))
        self.assertIn('type: boolean', host_input.group('body'))
        self.assertIn('coverage: ${{ inputs.coverage }}', host_workflow)

        api_workflow = (
            ROOT / '.github/workflows/nexus-auth-workbench-api-docker-image.yml'
        ).read_text(encoding='utf-8')
        self.assertNotRegex(api_workflow, r'(?m)^\s+coverage:')

    @unittest.skipUnless(BASH, 'Bash is required to execute the Host runtime contract step')
    def test_release_host_runtime_contract_checks_entrypoint_and_coverage_dependencies(self) -> None:
        verify_host = step_script(
            '      - name: Verify Host runtime contract\n',
            '      - name: Scan image',
            WORKFLOW,
        )
        image = 'nexusauth-release:scan'
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            generated_root = base / 'generated'
            generate_start_script(WORKFLOW, generated_root)
            generated_script = generated_root / 'start.sh'

            scenarios = (
                ('coverage-disabled', 'false', False, False, None, True, None),
                ('coverage-enabled', 'true', True, True, None, True, None),
                ('wrong-entrypoint', 'false', True, True, 'entrypoint', False, 'ENTRYPOINT'),
                ('wrong-coverage', 'true', True, True, 'coverage', False, 'COVERAGE'),
                ('missing-dotnet-coverage', 'true', False, True, None, False, None),
                ('missing-sidecar', 'true', True, False, None, False, None),
            )
            for (
                name,
                expected_coverage,
                coverage_tools,
                sidecar,
                mutation,
                succeeds,
                expected_error,
            ) in scenarios:
                with self.subTest(case=name):
                    case_root = base / name
                    result, calls = run_docker_step(
                        verify_host,
                        case_root,
                        generated_script,
                        {
                            image: host_image_configuration(
                                expected_coverage,
                                mutation,
                            )
                        },
                        environment={
                            'HOST_IMAGE': image,
                            'EXPECTED_COVERAGE': expected_coverage,
                        },
                        coverage_tools=coverage_tools,
                        sidecar=sidecar,
                    )

                    if expected_error:
                        self.assertIn(expected_error, result.stderr)
                    if not succeeds:
                        self.assertNotEqual(result.returncode, 0)
                        continue

                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertEqual(
                        len([call for call in calls if call[:2] == ['image', 'inspect']]),
                        3,
                    )
                    probes = [
                        call for call in calls
                        if call[:1] == ['run']
                        and option_values(call, '--entrypoint') == ['sh']
                    ]
                    self.assertEqual(len(probes), 1)
                    self.assertEqual(
                        option_values(probes[0], '--env'),
                        [f'REQUIRE_COVERAGE={expected_coverage}'],
                    )

    @unittest.skipUnless(BASH, 'Bash is required to execute the generated start script')
    def test_host_start_script_runs_coverage_collect_and_cleans_up(self) -> None:
        mock_process = textwrap.dedent("""\
            import json
            import os
            import pathlib
            import sys
            import time

            command = os.environ['MOCK_COMMAND']
            args = sys.argv[1:]
            log_dir = pathlib.Path(os.environ['MOCK_LOG_DIR'])
            marker = pathlib.Path(os.environ['MOCK_HOST_DONE'])

            if command == 'dotnet-coverage':
                category = 'collect'
            elif args and pathlib.Path(args[0]).name == 'Coverage.Sidecar.dll':
                category = 'sidecar'
            elif args and pathlib.Path(args[0]).name == 'NexusAuth.Host.dll':
                category = 'host'
            else:
                category = 'other'

            with (log_dir / f'{category}.log').open('a', encoding='utf-8') as log:
                log.write(json.dumps(args) + '\\n')

            if command == 'dotnet-coverage':
                try:
                    separator = args.index('--')
                except ValueError:
                    raise SystemExit(64)
                child = args[separator + 1:]
                if not child:
                    raise SystemExit(64)
                os.execvp(child[0], child)

            if category == 'sidecar':
                deadline = time.monotonic() + 1
                while not marker.exists() and time.monotonic() < deadline:
                    time.sleep(0.01)
                if marker.exists():
                    time.sleep(0.1)
            elif category == 'host':
                marker.touch()
            elif category == 'other':
                raise SystemExit(64)
        """)
        wrapper = textwrap.dedent("""\
            #!/bin/sh
            MOCK_COMMAND={name} exec "$MOCK_PYTHON" "$MOCK_SCRIPT" "$@"
        """)

        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            for workflow in WORKFLOWS:
                workflow_root = base / workflow.stem
                workflow_root.mkdir()
                generated = generate_start_script(workflow, workflow_root)
                self.assertEqual(
                    generated,
                    inline_start_script(workflow),
                    workflow.name,
                )

                cases = (
                    'default',
                    'custom-output-and-sidecar',
                    'missing-serviceuk',
                    'empty-serviceuk',
                    'missing-sidecar',
                    'coverage-disabled',
                )
                for case in cases:
                    with self.subTest(workflow=workflow.name, case=case):
                        case_root = workflow_root / case
                        case_root.mkdir()
                        logs = case_root / 'logs'
                        logs.mkdir()
                        mock_bin = case_root / 'bin'
                        mock_bin.mkdir()
                        mock_script = case_root / 'mock.py'
                        mock_script.write_text(mock_process, encoding='utf-8')
                        for name in ('dotnet', 'dotnet-coverage'):
                            executable = mock_bin / name
                            executable.write_text(
                                wrapper.format(name=name),
                                encoding='utf-8',
                            )
                            executable.chmod(0o755)

                        env = os.environ.copy()
                        for key in (
                            'COVERAGE',
                            'SERVICEUK',
                            'DOTNET_COVERAGE_DIR',
                            'DOTNET_COVERAGE_OUTPUT',
                            'DOTNET_COVERAGE_FORMAT',
                            'DOTNET_COVERAGE_INCLUDE_FILES',
                            'SIDECAR_DLL',
                        ):
                            env.pop(key, None)
                        env.update({
                            'PATH': str(mock_bin) + os.pathsep + env.get('PATH', ''),
                            'MOCK_LOG_DIR': str(logs),
                            'MOCK_HOST_DONE': str(case_root / 'host.done'),
                            'MOCK_PYTHON': sys.executable,
                            'MOCK_SCRIPT': str(mock_script),
                        })

                        default_sidecar = (
                            case_root / 'opt/coverage-sidecar/Coverage.Sidecar.dll'
                        )
                        default_sidecar.parent.mkdir(parents=True)
                        default_sidecar.touch()

                        # Run the copied script without host filesystem paths or a network listener.
                        local_script = re.sub(
                            r'/coverage(?=$|[/"}\s])',
                            str(case_root / 'coverage'),
                            re.sub(
                                r'\(echo > "/dev/tcp/[^\n]+?\) 2>/dev/null',
                                'true',
                                generated,
                            )
                            .replace(
                                '/opt/coverage-sidecar',
                                str(case_root / 'opt/coverage-sidecar'),
                            )
                            .replace('/app/', str(case_root / 'app') + '/'),
                        )

                        def read_log(category: str) -> list[list[str]]:
                            path = logs / f'{category}.log'
                            if not path.exists():
                                return []
                            return [
                                json.loads(line)
                                for line in path.read_text(encoding='utf-8').splitlines()
                            ]

                        expected_failure = False
                        expected_sidecar = default_sidecar
                        expected_coverage_dir = case_root / 'coverage'
                        expected_output = expected_coverage_dir / 'coverage.cobertura.xml'
                        expected_format = 'cobertura'
                        expected_include = None
                        env['COVERAGE'] = 'true'
                        env['SERVICEUK'] = 'nexus-auth-host'

                        if case == 'custom-output-and-sidecar':
                            expected_sidecar = (
                                case_root / 'custom-sidecar/Coverage.Sidecar.dll'
                            )
                            expected_sidecar.parent.mkdir(parents=True)
                            expected_sidecar.touch()
                            expected_coverage_dir = case_root / 'coverage-custom'
                            expected_output = case_root / 'reports' / 'host.xml'
                            expected_output.parent.mkdir()
                            expected_format = 'xml'
                            expected_include = '/app/NexusAuth.Host.dll'
                            env.update({
                                'SERVICEUK': 'nexus-auth-prod',
                                'DOTNET_COVERAGE_DIR': str(expected_coverage_dir),
                                'DOTNET_COVERAGE_OUTPUT': str(expected_output),
                                'DOTNET_COVERAGE_FORMAT': expected_format,
                                'DOTNET_COVERAGE_INCLUDE_FILES': expected_include,
                                'SIDECAR_DLL': str(expected_sidecar),
                            })
                        elif case == 'missing-serviceuk':
                            expected_failure = True
                            env.pop('SERVICEUK')
                        elif case == 'empty-serviceuk':
                            expected_failure = True
                            env['SERVICEUK'] = ''
                        elif case == 'missing-sidecar':
                            expected_failure = True
                            expected_sidecar = (
                                case_root / 'missing/Coverage.Sidecar.dll'
                            )
                            env['SIDECAR_DLL'] = str(expected_sidecar)
                        elif case == 'coverage-disabled':
                            env['COVERAGE'] = 'false'
                            env.pop('SERVICEUK')
                            env['SIDECAR_DLL'] = str(
                                case_root / 'missing/Coverage.Sidecar.dll'
                            )

                        result = subprocess.run(
                            [BASH, '-c', local_script],
                            cwd=case_root,
                            env=env,
                            capture_output=True,
                            text=True,
                            timeout=5,
                        )

                        collect_calls = read_log('collect')
                        host_calls = read_log('host')
                        sidecar_calls = read_log('sidecar')
                        self.assertEqual(read_log('other'), [])

                        if expected_failure:
                            self.assertNotEqual(
                                result.returncode,
                                0,
                                result.stdout + result.stderr,
                            )
                            self.assertEqual(collect_calls, [])
                            self.assertEqual(host_calls, [])
                            invalid_input = (
                                str(expected_sidecar)
                                if case == 'missing-sidecar'
                                else 'SERVICEUK'
                            )
                            self.assertIn(invalid_input, result.stderr)
                            continue

                        self.assertEqual(
                            result.returncode,
                            0,
                            result.stdout + result.stderr,
                        )
                        if case == 'coverage-disabled':
                            self.assertEqual(collect_calls, [])
                            self.assertEqual(sidecar_calls, [])
                            self.assertEqual(len(host_calls), 1)
                            self.assertEqual(
                                Path(host_calls[0][0]).name,
                                'NexusAuth.Host.dll',
                            )
                            self.assertEqual(
                                host_calls[0][1:],
                                ['--urls', 'http://+:8080'],
                            )
                            continue

                        self.assertEqual(len(collect_calls), 1)
                        collect = collect_calls[0]
                        self.assertEqual(collect[0], 'collect')
                        separator = collect.index('--')
                        options = collect[1:separator]
                        self.assertEqual(len(options) % 2, 0, collect)
                        parsed = dict(zip(options[::2], options[1::2]))
                        expected_options = {
                            '--session-id': env['SERVICEUK'],
                            '--output': str(expected_output),
                            '--output-format': expected_format,
                        }
                        if expected_include:
                            expected_options['--include-files'] = expected_include
                        self.assertEqual(parsed, expected_options)
                        host_command = collect[separator + 1:]
                        self.assertEqual(host_command[0], 'dotnet')
                        self.assertEqual(
                            Path(host_command[1]).name,
                            'NexusAuth.Host.dll',
                        )
                        self.assertEqual(
                            host_command[2:],
                            ['--urls', 'http://+:8080'],
                        )

                        self.assertEqual(len(host_calls), 1)
                        self.assertEqual(
                            Path(host_calls[0][0]).name,
                            'NexusAuth.Host.dll',
                        )
                        self.assertEqual(
                            host_calls[0][1:],
                            ['--urls', 'http://+:8080'],
                        )
                        self.assertEqual(
                            sidecar_calls,
                            [[str(expected_sidecar), '--urls', 'http://+:6200']],
                        )
                        self.assertTrue(expected_coverage_dir.is_dir())

    def test_runtime_pins_include_a_fixed_supported_patch(self) -> None:
        expected_host = (
            '18790997531/dotnet-runtime-coverage:10.0-beta-v1@'
            'sha256:36335d7365cbe2733d37a34f8547aff155b7d366715eaf8dca2d4b12cb7a46c4'
        )
        expected_api = (
            'mcr.microsoft.com/dotnet/aspnet:10.0.16@'
            'sha256:482bca7e7729e4a3231f67968b91a9ae167943e8d9f1c9b3e8f4ec0216c3afeb'
        )

        host_contents = (ROOT / 'src/NexusAuth.Host/Dockerfile').read_text(encoding='utf-8')
        host_match = re.search(r'^FROM (\S+) AS runtime$', host_contents, re.MULTILINE)
        self.assertIsNotNone(host_match, 'src/NexusAuth.Host/Dockerfile')
        self.assertEqual(host_match.group(1), expected_host)
        self.assertRegex(host_match.group(1), r'@sha256:[0-9a-f]{64}$')

        api_contents = (ROOT / 'admin/src/NexusAuth.Workbench.Api/Dockerfile').read_text(encoding='utf-8')
        api_match = re.search(
            r'^FROM (mcr\.microsoft\.com/dotnet/aspnet:(\d+)\.(\d+)\.(\d+)@sha256:[0-9a-f]{64}) AS runtime$',
            api_contents,
            re.MULTILINE,
        )
        self.assertIsNotNone(api_match, 'admin/src/NexusAuth.Workbench.Api/Dockerfile')
        self.assertGreaterEqual(tuple(map(int, api_match.groups()[1:])), (10, 0, 16))
        self.assertEqual(api_match.group(1), expected_api)

    @unittest.skipUnless(BASH, 'Bash is required to execute the release validation script')
    def test_release_validation_rejects_untrusted_inputs_and_existing_tags(self) -> None:
        script = step_script('      - id: input\n', '\n  checks:')
        with tempfile.TemporaryDirectory() as temp:
            env = os.environ | {
                'GITHUB_REPOSITORY': 'Zevlune/NexusAuth',
                'GITHUB_REF': 'refs/heads/main',
                'GITHUB_OUTPUT': (Path(temp) / 'outputs').as_posix(),
                'TARGET': 'host',
                'HOST_DOCKERFILE': (ROOT / 'src/NexusAuth.Host/Dockerfile').read_text(encoding='utf-8'),
                'WORKBENCH_API_DOCKERFILE': (ROOT / 'admin/src/NexusAuth.Workbench.Api/Dockerfile').read_text(encoding='utf-8'),
                'IMAGE_TAG': '1.2.3',
                'MOCK_STATUS': '404',
            }
            for changes, expected in (
                ({}, 0),
                ({'IMAGE_TAG': '1.0.0'}, 0),
                ({'TARGET': 'api', 'IMAGE_TAG': '1.0.0-rc'}, 0),
                ({'TARGET': 'dashboard', 'IMAGE_TAG': '0.12.345-rc'}, 0),
                ({'IMAGE_TAG': '2.0.0-rc-110'}, 0),
                ({'TARGET': 'api', 'IMAGE_TAG': '1.0.0-rc-1'}, 0),
                ({'TARGET': 'api', 'IMAGE_TAG': '1.0.0-rc-0001'}, 0),
                ({'TARGET': 'dashboard', 'IMAGE_TAG': '0.12.345-rc-9'}, 0),
                ({'TARGET': 'dashboard', 'IMAGE_TAG': '0.12.345-rc-1234'}, 0),
                ({'IMAGE_TAG': '1' * 124 + '.0.0'}, 0),
                ({'IMAGE_TAG': '1' * 125 + '.0.0'}, 1),
                ({'IMAGE_TAG': 'v1.0.0'}, 1),
                ({'IMAGE_TAG': '1.0'}, 1),
                ({'IMAGE_TAG': '1.0.0.1'}, 1),
                ({'IMAGE_TAG': '01.0.0'}, 1),
                ({'IMAGE_TAG': '1.00.0-rc'}, 1),
                ({'IMAGE_TAG': '1.0.01'}, 1),
                ({'TARGET': 'api', 'IMAGE_TAG': '1.0.0-rc1'}, 1),
                ({'TARGET': 'dashboard', 'IMAGE_TAG': '1.0.0-beta'}, 1),
                ({'IMAGE_TAG': '1.0.0-RC'}, 1),
                ({'IMAGE_TAG': '1.0.0-rc.1'}, 1),
                ({'IMAGE_TAG': '2.0.0-rc-00001'}, 1),
                ({'IMAGE_TAG': '2.0.0-rc-'}, 1),
                ({'IMAGE_TAG': '2.0.0-rc-abc'}, 1),
                ({'IMAGE_TAG': '2.0.0-rc-rc'}, 1),
                ({'IMAGE_TAG': '2.0.0-RC-110'}, 1),
                ({'IMAGE_TAG': '2.0.0-rc-110', 'MOCK_STATUS': '200'}, 1),
                ({'IMAGE_TAG': '1.0.0+build'}, 1),
                ({'IMAGE_TAG': '1.0.0 '}, 1),
                ({'HOST_DOCKERFILE': ''}, 1),
                ({'HOST_DOCKERFILE': ' \t\r\n'}, 1),
                ({'TARGET': 'api', 'HOST_DOCKERFILE': ''}, 0),
                ({'TARGET': 'api', 'WORKBENCH_API_DOCKERFILE': ''}, 1),
                ({'TARGET': 'api', 'WORKBENCH_API_DOCKERFILE': ' \t\n'}, 1),
                ({'TARGET': 'dashboard', 'HOST_DOCKERFILE': '', 'WORKBENCH_API_DOCKERFILE': ''}, 0),
                ({'GITHUB_REF': 'refs/heads/feature'}, 1),
                ({'GITHUB_REPOSITORY': 'other/repository'}, 1),
                ({'IMAGE_TAG': 'latest'}, 1),
                ({'IMAGE_TAG': '1.2.3;echo injected'}, 1),
                ({'TARGET': 'unknown'}, 1),
                ({'MOCK_STATUS': '200'}, 1),
                ({'MOCK_STATUS': '503'}, 1),
            ):
                with self.subTest(changes=changes):
                    output = Path(env['GITHUB_OUTPUT'])
                    output.write_text('', encoding='utf-8')
                    result = subprocess.run(
                        [BASH, '-eo', 'pipefail', '-c', 'curl() { printf "%s" "$MOCK_STATUS"; }\n' + script],
                        env=env | changes, capture_output=True, text=True, check=False,
                    )
                    self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
                    if expected == 0:
                        outputs = dict(line.split('=', 1) for line in output.read_text().splitlines())
                        target = changes.get('TARGET', 'host')
                        image, path = {
                            'host': ('nexusauth', ''),
                            'api': ('nexusauth-workbench-api', ''),
                            'dashboard': ('nexusauth-workbench-dashboard', 'admin/src/NexusAuth.Workbench.Dashboard/Dockerfile'),
                        }[target]
                        self.assertEqual(outputs['image'], '18790997531/' + image)
                        self.assertEqual(outputs['dockerfile'], path)

    @unittest.skipUnless(BASH, 'Bash is required to execute the release scripts')
    def test_only_verified_version_is_pushed_once(self) -> None:
        export = step_script('      - name: Export scanned image locally', '      - name: Sign image provenance')
        publish = step_script('      - name: Verify and push version once')
        mocks = r"""
            curl() { printf "%s" "$MOCK_STATUS"; }
            docker() { echo "unexpected docker $*" >> "$MOCK_LOG"; return 1; }
            skopeo() {
                echo "skopeo $*" >> "$MOCK_LOG"
                if [[ "$2" == --digestfile ]]; then
                    printf '%s' "$DIGEST" > "$3"
                else
                    return "$MOCK_PUSH"
                fi
            }
            gh() {
                echo "verify $3" >> "$MOCK_LOG"
                if [[ "$3" == oci://* ]]; then return "$MOCK_REMOTE"; fi
                return "$MOCK_LOCAL"
            }
        """
        with tempfile.TemporaryDirectory() as temp:
            log = Path(temp) / 'commands'
            output = Path(temp) / 'outputs'
            env = os.environ | {
                'GITHUB_REPOSITORY': 'Zevlune/NexusAuth', 'GITHUB_SHA': 'a' * 40,
                'IMAGE': 'example/app', 'IMAGE_TAG': '1.2.3', 'DIGEST': 'sha256:' + 'b' * 64,
                'RUNNER_TEMP': Path(temp).as_posix(), 'GITHUB_OUTPUT': output.as_posix(),
                'MOCK_LOG': log.as_posix(), 'MOCK_STATUS': '404',
                'MOCK_LOCAL': '0', 'MOCK_REMOTE': '0', 'MOCK_PUSH': '0',
            }
            local = env['RUNNER_TEMP'] + '/image'
            version = 'docker.io/example/app:1.2.3'
            commands = [
                f"skopeo copy --digestfile {env['RUNNER_TEMP']}/digest docker-daemon:nexusauth-release:scan oci:{local}",
                f"verify {local}/blobs/sha256/{env['DIGEST'][7:]}",
                f"skopeo copy --preserve-digests oci:{local} docker://{version}",
                f"verify oci://{version}",
            ]
            for changes, count in (
                ({'DIGEST': 'invalid'}, 1),
                ({'MOCK_LOCAL': '1'}, 2),
                ({'MOCK_STATUS': '200'}, 2),
                ({'MOCK_STATUS': '503'}, 2),
                ({'MOCK_PUSH': '1'}, 3),
                ({'MOCK_REMOTE': '1'}, 4),
                ({}, 4),
            ):
                with self.subTest(changes=changes):
                    log.write_text('')
                    output.write_text('')
                    result = subprocess.run(
                        [BASH, '-eo', 'pipefail', '-c', mocks + export + '\n' + publish],
                        env=env | changes, capture_output=True, text=True, check=False,
                    )
                    self.assertEqual(result.returncode, int(bool(changes)), result.stdout + result.stderr)
                    self.assertEqual(log.read_text().splitlines(), commands[:count])
                    if not changes:
                        self.assertEqual(output.read_text().splitlines(), [f"digest={env['DIGEST']}"])


if __name__ == '__main__':
    unittest.main()
