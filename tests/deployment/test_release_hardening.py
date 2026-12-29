import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / '.github/workflows/nexus-auth-release.yml'
BASH = (
    'C:/Program Files/Git/bin/bash.exe'
    if Path('C:/Program Files/Git/bin/bash.exe').exists()
    else shutil.which('bash')
)


def step_script(start: str, end: str | None = None) -> str:
    workflow = WORKFLOW.read_text(encoding='utf-8')
    step = workflow.split(start, 1)[1]
    if end:
        step = step.split(end, 1)[0]
    return textwrap.dedent(step.split('        run: |\n', 1)[1])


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

    def test_host_startup_scripts_check_mapped_config_permissions(self) -> None:
        for relative in ('.github/workflows/pr-ci.yml', '.github/workflows/nexus-auth-release.yml'):
            workflow = (ROOT / relative).read_text(encoding='utf-8')
            with self.subTest(workflow=relative):
                self.assertIn('check_config_readability()', workflow)
                self.assertIn('"/app/appsettings.json"', workflow)
                self.assertIn('"/app/appsettings.${environment_name}.json"', workflow)
                self.assertIn('[ ! -r "$config" ]', workflow)
                self.assertIn('chmod 0555 start.sh', workflow)

        dockerfile = (ROOT / 'src/NexusAuth.Host/Dockerfile').read_text(encoding='utf-8')
        self.assertIn('RUN chmod 0555 /app/start.sh', dockerfile)
        self.assertIn('test -x /app/start.sh', dockerfile)
        self.assertIn('USER $APP_UID', dockerfile)

    @unittest.skipUnless(BASH, 'Bash is required to execute the generated start script')
    def test_release_start_script_controls_coverage_sidecar(self) -> None:
        generate = step_script(
            '      - name: Generate Host runtime startup script\n',
            '      - name: Build image for scanning',
        )
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            subprocess.run([BASH, '-ec', generate], cwd=root, check=True, timeout=10)
            # Run the generated script against a temporary copy of the image layout.
            script = (root / 'start.sh').read_text(encoding='utf-8')
            script = script.replace('/app/', './app/').replace('/opt/coverage-sidecar/', './opt/coverage-sidecar/')
            default = './opt/coverage-sidecar/Coverage.Sidecar.dll'
            (root / default).parent.mkdir(parents=True)
            (root / default).touch()
            (root / 'custom.dll').touch()

            # Host exit stops the sidecar, so wait for its call to be recorded first.
            dotnet = root / 'dotnet'
            dotnet.write_text(r"""#!/bin/sh
printf '%s\n' "$*"
if [ "$1" != NexusAuth.Host.dll ]; then
    touch sidecar.started
elif [ "$COVERAGE" = true ]; then
    attempts=0
    while [ ! -f sidecar.started ]; do
        attempts=$((attempts + 1))
        [ "$attempts" -le 100 ] || exit 1
        sleep 0.02
    done
fi
""", encoding='utf-8')
            dotnet.chmod(0o755)

            host = 'NexusAuth.Host.dll --urls http://+:8080'
            cases = (
                ('true', '', 0, [host, f'{default} --urls http://+:6200']),
                ('true', 'custom.dll', 0, [host, 'custom.dll --urls http://+:6200']),
                ('true', 'missing.dll', 1, []),
                ('false', 'missing.dll', 0, [host]),
            )
            for coverage, override, status, calls in cases:
                with self.subTest(coverage=coverage, override=override):
                    (root / 'sidecar.started').unlink(missing_ok=True)
                    env = dict(os.environ, COVERAGE=coverage, SIDECAR_DLL=override)
                    env['PATH'] = temp + os.pathsep + env['PATH']
                    result = subprocess.run(
                        [BASH, '-c', script], cwd=root, env=env,
                        capture_output=True, text=True, timeout=10,
                    )
                    self.assertEqual(result.returncode, status, result.stderr)
                    self.assertCountEqual(result.stdout.splitlines(), calls)
                    if status:
                        self.assertIn("'missing.dll' does not exist", result.stderr)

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
