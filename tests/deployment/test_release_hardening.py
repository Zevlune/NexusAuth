import os
import re
import shutil
import subprocess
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
        self.assertLess(release.index('      - name: Scan image'), release.index('      - name: Push scanned candidate'))
        self.assertLess(release.index('      - name: Sign image provenance'), release.index('      - name: Verify provenance and promote'))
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
                'IMAGE_TAG': '1.2.3',
                'MOCK_STATUS': '404',
            }
            for changes, expected in (
                ({}, 0),
                ({'GITHUB_REF': 'refs/heads/feature'}, 1),
                ({'GITHUB_REPOSITORY': 'other/repository'}, 1),
                ({'IMAGE_TAG': 'latest'}, 1),
                ({'IMAGE_TAG': '1.2.3;echo injected'}, 1),
                ({'TARGET': 'unknown'}, 1),
                ({'MOCK_STATUS': '200'}, 1),
                ({'MOCK_STATUS': '503'}, 1),
            ):
                with self.subTest(changes=changes):
                    result = subprocess.run(
                        [BASH, '-eo', 'pipefail', '-c', 'curl() { printf "%s" "$MOCK_STATUS"; }\n' + script],
                        env=env | changes, capture_output=True, text=True, check=False,
                    )
                    self.assertEqual(result.returncode, expected, result.stdout + result.stderr)

    @unittest.skipUnless(BASH, 'Bash is required to execute the release promotion script')
    def test_unverified_provenance_cannot_promote_an_image(self) -> None:
        script = step_script('      - name: Verify provenance and promote\n')
        with tempfile.TemporaryDirectory() as temp:
            log = Path(temp) / 'docker.log'
            env = os.environ | {
                'GITHUB_REPOSITORY': 'Zevlune/NexusAuth',
                'GITHUB_SHA': 'a' * 40,
                'IMAGE': '18790997531/nexusauth',
                'IMAGE_TAG': '1.2.3',
                'DIGEST': 'sha256:' + 'b' * 64,
                'MOCK_LOG': log.as_posix(),
                'MOCK_STATUS': '404',
            }
            mocks = 'curl() { printf "%s" "$MOCK_STATUS"; }\n' + \
                'gh() { return "$MOCK_VERIFY"; }\n' + \
                'docker() { printf "%s\\n" "$*" >> "$MOCK_LOG"; }\n'
            for verdict, status, expected in (('1', '404', 1), ('0', '200', 1), ('0', '404', 0)):
                with self.subTest(verdict=verdict, status=status):
                    result = subprocess.run(
                        [BASH, '-eo', 'pipefail', '-c', mocks + script],
                        env=env | {'MOCK_VERIFY': verdict, 'MOCK_STATUS': status},
                        capture_output=True, text=True, check=False,
                    )
                    self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
                    self.assertEqual(log.exists(), expected == 0)


if __name__ == '__main__':
    unittest.main()
