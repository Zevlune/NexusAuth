import json
import re
import subprocess
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def read(relative_path: str) -> str:
    return (ROOT / relative_path).read_text(encoding="utf-8")


def read_json(relative_path: str) -> dict:
    return json.loads(read(relative_path))


def compose_service(compose: str, service: str) -> str:
    lines = compose.splitlines()
    marker = f"  {service}:"
    try:
        start = lines.index(marker)
    except ValueError as error:
        raise AssertionError(f"Compose service {service!r} was not found") from error

    block = []
    for line in lines[start + 1 :]:
        if re.match(r"^  [A-Za-z0-9_.-]+:\s*$", line) or (
            line and not line.startswith(" ")
        ):
            break
        block.append(line)
    return "\n".join(block)


def find_key_values(value, key: str) -> list:
    matches = []
    if isinstance(value, dict):
        for current_key, current_value in value.items():
            if current_key == key:
                matches.append(current_value)
            matches.extend(find_key_values(current_value, key))
    elif isinstance(value, list):
        for item in value:
            matches.extend(find_key_values(item, key))
    return matches


class DeploymentDefaultsTests(unittest.TestCase):
    def test_workbench_base_appsettings_keep_safe_defaults(self) -> None:
        settings = read_json("admin/src/NexusAuth.Workbench.Api/appsettings.json")
        development = read_json(
            "admin/src/NexusAuth.Workbench.Api/appsettings.Development.json"
        )

        self.assertIsNone(settings["Swagger"]["Enabled"])
        self.assertEqual(settings["ConnectionStrings"]["Default"], "")
        self.assertEqual(settings["Bootstrap"]["ResourceName"], "nexusauth.workbench.api")
        self.assertEqual(
            settings["Bootstrap"]["ResourceDisplayName"],
            "NexusAuth Workbench API",
        )
        self.assertIn("Redis", settings["Auth"]["FlowState"])
        self.assertEqual(development["Auth"]["ClientSecret"], "")

    def test_workbench_production_json_and_default_mount_are_secure(self) -> None:
        settings = read_json("docker/workbench.appsettings.json")

        self.assertEqual(settings["Auth"]["Authority"], "")
        self.assertEqual(settings["Auth"]["ClientSecret"], "")
        self.assertIs(settings["Auth"]["RequireHttpsMetadata"], True)
        self.assertEqual(settings["Security"]["CookieSecurePolicy"], "Always")
        self.assertIs(settings["Swagger"]["Enabled"], False)
        self.assertIn(
            "REPLACE_WITH_DATABASE_PASSWORD",
            settings["ConnectionStrings"]["Default"],
        )

        admin_api = compose_service(read("docker-compose.yml"), "admin-api")
        self.assertIn(
            "${NEXUSAUTH_WORKBENCH_APPSETTINGS_FILE:-./docker/workbench.appsettings.json}"
            ":/app/appsettings.${ASPNETCORE_ENVIRONMENT:-Production}.json:ro",
            admin_api,
        )
        self.assertNotRegex(
            admin_api,
            r"NEXUSAUTH_WORKBENCH_(?:AUTH|BOOTSTRAP|CONNECTION_STRINGS|SECURITY|SWAGGER)",
        )

    def test_workbench_api_trusts_only_the_dedicated_dashboard_proxy_network(self) -> None:
        subnet = "${NEXUSAUTH_WORKBENCH_PROXY_SUBNET:-172.30.56.0/28}"
        for compose_file, settings_files in (
            (
                "docker-compose.yml",
                ("docker/workbench.appsettings.json", "docker/workbench.local.appsettings.json"),
            ),
            ("deploy/direct/compose.yml", ("deploy/direct/workbench.appsettings.example.json",)),
        ):
            with self.subTest(compose_file=compose_file):
                compose = read(compose_file)
                self.assertIn(f"- subnet: {subnet}", compose)
                self.assertRegex(compose, r"workbench-proxy:\s+internal: true")
                admin_api = compose_service(compose, "admin-api")
                dashboard = compose_service(compose, "dashboard")
                self.assertIn("- workbench-proxy", admin_api)
                self.assertNotIn("- workbench-edge", admin_api)
                self.assertNotIn("ports:", admin_api)
                self.assertIn("- workbench-proxy", dashboard)
                self.assertIn("- workbench-edge", dashboard)
                self.assertNotIn("- default", dashboard)
            for settings_file in settings_files:
                with self.subTest(settings_file=settings_file):
                    security = read_json(settings_file)["Security"]
                    self.assertIs(security["ForwardedHeadersEnabled"], True)
                    self.assertEqual(security["KnownNetworks"], "172.30.56.0/28")
                    self.assertFalse(security.get("KnownProxies"))

    def test_production_init_contains_every_cleanup_index(self) -> None:
        init = read("production-init.sql")
        cleanup = read("authentication-data-cleanup-production-init.sql")
        indexes = re.findall(r"CREATE INDEX IF NOT EXISTS (\w+)", cleanup)
        self.assertTrue(indexes)
        for index in indexes:
            with self.subTest(index=index):
                self.assertRegex(init, rf"CREATE (?:UNIQUE )?INDEX (?:IF NOT EXISTS )?{index}\b")

    def test_local_compose_selects_local_http_configuration(self) -> None:
        settings = read_json("docker/workbench.local.appsettings.json")

        self.assertEqual(settings["Auth"]["Authority"], "http://localhost:5100")
        self.assertEqual(
            settings["Auth"]["RedirectUri"],
            "http://localhost:5560/signin-oidc",
        )
        self.assertEqual(
            settings["Auth"]["PostLogoutRedirectUri"],
            "http://localhost:5560/",
        )
        self.assertIs(settings["Auth"]["RequireHttpsMetadata"], False)
        self.assertEqual(settings["Security"]["CookieSecurePolicy"], "SameAsRequest")
        self.assertEqual("", settings["ConnectionStrings"]["Default"])
        self.assertEqual("", settings["Auth"]["ClientSecret"])

        admin_api = compose_service(read("docker-compose.local.yml"), "admin-api")
        self.assertIn(
            "${NEXUSAUTH_WORKBENCH_APPSETTINGS_FILE:-./docker/workbench.local.appsettings.json}"
            ":/app/appsettings.${ASPNETCORE_ENVIRONMENT:-Production}.json:ro",
            admin_api,
        )

    def test_compose_requires_explicit_secrets_and_propagates_them(self) -> None:
        compose = read("docker-compose.yml")
        db = compose_service(compose, "db")
        host = compose_service(compose, "sso")
        workbench = compose_service(compose, "admin-api")
        self.assertIn("${POSTGRES_PASSWORD:?", db)
        self.assertIn("ConnectionStrings__Default: ${NEXUSAUTH_DATABASE_CONNECTION_STRING:?", host)
        self.assertIn("Jwt__SigningPassword: ${NEXUSAUTH_SIGNING_PASSWORD:?", host)
        self.assertIn("ConnectionStrings__Default: ${NEXUSAUTH_DATABASE_CONNECTION_STRING:?", workbench)
        self.assertIn("Auth__ClientSecret: ${NEXUSAUTH_WORKBENCH_CLIENT_SECRET:?", workbench)
        self.assertEqual("", read_json("src/NexusAuth.Host/appsettings.json")["ConnectionStrings"]["Default"])
        for settings_file in ("docker/host.appsettings.json", "docker/host.local.appsettings.json"):
            settings = read_json(settings_file)
            self.assertEqual("", settings["ConnectionStrings"]["Default"])
            self.assertEqual("", settings["Jwt"]["SigningPassword"])

    def test_webauthn_compose_requires_explicit_secrets(self) -> None:
        compose = read("docker-compose.webauthn.yml")
        self.assertIn("${WEBAUTHN_NEXUSAUTH_POSTGRES_PASSWORD:?", compose)
        self.assertIn("ConnectionStrings__Default: ${WEBAUTHN_NEXUSAUTH_DATABASE_CONNECTION_STRING:?", compose)
        self.assertIn("Jwt__SigningPassword: ${WEBAUTHN_NEXUSAUTH_SIGNING_PASSWORD:?", compose)
        settings = read_json("docker/webauthn-host.appsettings.json")
        self.assertEqual("", settings["ConnectionStrings"]["Default"])
        self.assertEqual("", settings["Jwt"]["SigningPassword"])

    def test_direct_workbench_uses_single_authority_json_and_callbacks(self) -> None:
        workbench = read_json("deploy/direct/workbench.appsettings.example.json")
        sso = read_json("deploy/direct/sso.appsettings.example.json")

        self.assertEqual(
            find_key_values(workbench, "Authority"),
            ["https://sso.example.com"],
        )
        self.assertEqual(sso["Jwt"]["Issuer"], "https://sso.example.com")
        self.assertEqual(workbench["Auth"]["ClientSecret"], "")
        self.assertEqual(
            workbench["Auth"]["RedirectUri"],
            "https://workbench.example.com/signin-oidc",
        )
        self.assertEqual(
            workbench["Auth"]["PostLogoutRedirectUri"],
            "https://workbench.example.com/",
        )

        admin_api = compose_service(read("deploy/direct/compose.yml"), "admin-api")
        self.assertIn(
            "./workbench.appsettings.json:/app/appsettings.Production.json:ro",
            admin_api,
        )
        self.assertIn("path: ./workbench.env", admin_api)
        environment_entries = [
            line.strip()
            for line in read("deploy/direct/workbench.env.example").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        self.assertTrue(environment_entries)
        self.assertTrue(
            all(entry.startswith("ASPNETCORE_") for entry in environment_entries),
            environment_entries,
        )

    def test_shell_scripts_are_checked_out_with_lf(self) -> None:
        attributes = read(".gitattributes")
        self.assertRegex(attributes, r"(?m)^\*\.sh\s+text\s+eol=lf$")

        tracked_scripts = subprocess.check_output(
            ["git", "ls-files", "-z", "*.sh"],
            cwd=ROOT,
        ).split(b"\0")
        self.assertTrue(tracked_scripts)
        for script in filter(None, tracked_scripts):
            content = (ROOT / script.decode()).read_bytes()
            self.assertNotIn(b"\r", content, script.decode())

    def test_postgres_bootstrap_does_not_seed_scim_credentials(self) -> None:
        bootstrap = read("docker/postgres-init.sh")
        self.assertNotRegex(
            bootstrap,
            r"(?i)\bINSERT\s+INTO\s+\S*scim_service_principal_credentials\b",
        )

    def test_scim_container_tests_require_explicit_connection_settings(self) -> None:
        tests = read("tests/NexusAuth.Host.IntegrationTests/ScimContainerApiTests.cs")
        for variable in (
            "NEXUSAUTH_TEST_SCIM_BASE_URL",
            "NEXUSAUTH_TEST_SCIM_READ_TOKEN",
            "NEXUSAUTH_TEST_SCIM_READ_WRITE_TOKEN",
        ):
            self.assertIn(variable, tests)
        self.assertIn("Skip =", tests)
        self.assertNotIn("http://localhost:5100/scim/v2/", tests)

    def test_host_smtp_defaults_off_and_uses_appsettings(self) -> None:
        settings = read_json("src/NexusAuth.Host/appsettings.json")
        self.assertIs(settings["Smtp"]["Enabled"], False)

        compose = read("docker-compose.yml")
        self.assertNotIn("NEXUSAUTH_SMTP_", compose)
        self.assertNotIn("NEXUSAUTH_SMTP_", read("deploy/direct/sso.env.example"))


if __name__ == "__main__":
    unittest.main()
