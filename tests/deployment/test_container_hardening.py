import json
import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SHA256_DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")


def read(relative_path: str) -> str:
    return (ROOT / relative_path).read_text(encoding="utf-8")


def read_json(relative_path: str) -> dict:
    return json.loads(read(relative_path))


def service_block(compose: str, service: str) -> str:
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


def dockerignore_regex(pattern: str) -> re.Pattern[str]:
    pattern = pattern.removeprefix("./").strip("/")
    parts = []
    index = 0
    while index < len(pattern):
        if pattern.startswith("**/", index):
            parts.append("(?:.*/)?")
            index += 3
        elif pattern.startswith("**", index):
            parts.append(".*")
            index += 2
        elif pattern[index] == "*":
            parts.append("[^/]*")
            index += 1
        elif pattern[index] == "?":
            parts.append("[^/]")
            index += 1
        else:
            parts.append(re.escape(pattern[index]))
            index += 1
    return re.compile("^" + "".join(parts) + "(?:/.*)?$")


def is_dockerignored(path: str) -> bool:
    ignored = False
    for raw_line in read(".dockerignore").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        negated = line.startswith("!")
        pattern = line[1:] if negated else line
        if dockerignore_regex(pattern).match(path):
            ignored = not negated
    return ignored


class DockerfileHardeningTests(unittest.TestCase):
    def test_base_images_are_digest_pinned(self) -> None:
        for relative_path in (
            "src/NexusAuth.Host/Dockerfile",
            "admin/src/NexusAuth.Workbench.Api/Dockerfile",
            "admin/src/NexusAuth.Workbench.Dashboard/Dockerfile",
        ):
            with self.subTest(dockerfile=relative_path):
                images = re.findall(
                    r"(?m)^FROM\s+(\S+)",
                    read(relative_path),
                )
                self.assertTrue(images)
                for image in images:
                    self.assertRegex(image, SHA256_DIGEST, image)

    def test_dotnet_runtime_images_run_non_root_with_writable_state_dirs(self) -> None:
        for relative_path in (
            "src/NexusAuth.Host/Dockerfile",
            "admin/src/NexusAuth.Workbench.Api/Dockerfile",
        ):
            with self.subTest(dockerfile=relative_path):
                dockerfile = read(relative_path)
                runtime = dockerfile.rsplit("\nFROM ", 1)[1]
                self.assertIn("USER $APP_UID", runtime)
                self.assertNotRegex(runtime, r"(?m)^USER\s+(?:0|root)\s*$")
                self.assertIn("ENV HOME=/home/app", runtime)
                self.assertIn("/home/app/.aspnet/DataProtection-Keys", runtime)
                self.assertIn("/app/logs", runtime)
                self.assertIn("chown -R \"$APP_UID:$APP_UID\"", runtime)
                self.assertIn(
                    "COPY --from=build --chown=$APP_UID:$APP_UID /app/publish .",
                    runtime,
                )

    def test_dotnet_builds_copy_only_required_repository_paths(self) -> None:
        host = read("src/NexusAuth.Host/Dockerfile")
        workbench = read("admin/src/NexusAuth.Workbench.Api/Dockerfile")

        for dockerfile in (host, workbench):
            self.assertNotIn("COPY . .", dockerfile)
            self.assertIn(
                "COPY Directory.Build.props Directory.Packages.props nuget.config ./",
                dockerfile,
            )
            self.assertIn("COPY src/ src/", dockerfile)

        self.assertIn(
            "COPY admin/src/NexusAuth.Extension/ admin/src/NexusAuth.Extension/",
            workbench,
        )
        self.assertIn(
            "COPY admin/src/NexusAuth.Workbench.Api/ admin/src/NexusAuth.Workbench.Api/",
            workbench,
        )


class DockerBuildContextTests(unittest.TestCase):
    def test_private_overrides_and_session_directories_are_excluded(self) -> None:
        for path in (
            ".claude/settings.json",
            "packages/admin/.claude/session.json",
            "admin/src/NexusAuth.Workbench.Api/appsettings.Production.json",
            "src/NexusAuth.Host/appsettings.Staging.json",
            "docker/workbench.private.appsettings.json",
            "docker/host.local.appsettings.json",
            "docker/webauthn-host.local.appsettings.json",
            "deploy/direct/workbench.appsettings.json",
            "deploy/direct/sso.appsettings.json",
            "nested/cert.p12",
            "nexusauth-signing.pfx",
            "nested/.codex/sessions/state.json",
            "deploy/direct/signing/nexusauth-signing.pfx",
            "deploy/direct/sso.env",
            ".env",
            ".env.local",
            "nested/.env.production",
            "signing-key.json",
            "document/examples/wechat-miniprogram/project.private.config.json",
        ):
            with self.subTest(path=path):
                self.assertTrue(is_dockerignored(path), path)

    def test_defaults_and_publishable_templates_remain_in_context(self) -> None:
        for path in (
            ".env.example",
            "src/NexusAuth.Host/appsettings.json",
            "src/NexusAuth.Host/appsettings.Development.json",
            "admin/src/NexusAuth.Workbench.Api/appsettings.json",
            "admin/src/NexusAuth.Workbench.Api/appsettings.Development.json",
            "docker/host.appsettings.json",
            "docker/workbench.appsettings.json",
            "docker/webauthn-host.appsettings.json",
            "deploy/direct/sso.appsettings.example.json",
            "deploy/direct/workbench.appsettings.example.json",
            "document/appsettings.Host.complete.example.json",
            "demo/src/Demo.Bff/keys/demo-bff-private.pem",
        ):
            with self.subTest(path=path):
                self.assertFalse(is_dockerignored(path), path)


class ComposeHardeningTests(unittest.TestCase):
    def test_compose_images_are_digest_pinned_or_explicit_references(self) -> None:
        for relative_path in (
            "docker-compose.yml",
            "docker-compose.webauthn.yml",
            "docker-compose.apisix.yml",
            "deploy/direct/compose.yml",
        ):
            compose = read(relative_path)
            with self.subTest(compose=relative_path):
                self.assertNotIn(":latest", compose)
                for image in re.findall(r"(?m)^\s+image:\s*(.+)$", compose):
                    image = image.strip()
                    if image.startswith("${"):
                        self.assertRegex(image, r":\?Set NEXUSAUTH_")
                    else:
                        self.assertRegex(image, SHA256_DIGEST, image)

    def test_exposed_application_ports_are_loopback_only(self) -> None:
        for relative_path, services in (
            ("docker-compose.yml", ("db", "sso", "dashboard")),
            (
                "docker-compose.webauthn.yml",
                ("webauthn-nexusauth-db", "webauthn-nexusauth-sso"),
            ),
            ("docker-compose.apisix.yml", ("apisix",)),
            ("deploy/direct/compose.yml", ("sso", "dashboard")),
        ):
            compose = read(relative_path)
            for service in services:
                with self.subTest(compose=relative_path, service=service):
                    ports = re.findall(
                        r'(?m)^\s+-\s+"([^"]+)"$',
                        service_block(compose, service),
                    )
                    self.assertTrue(ports)
                    for mapping in ports:
                        self.assertTrue(
                            mapping.startswith("127.0.0.1:"),
                            f"{relative_path}:{service} publishes {mapping}",
                        )

    def test_non_root_volume_paths_and_named_logs_are_used(self) -> None:
        for relative_path in (
            "docker-compose.yml",
            "docker-compose.webauthn.yml",
            "deploy/direct/compose.yml",
        ):
            compose = read(relative_path)
            with self.subTest(compose=relative_path):
                self.assertNotIn("/root/.aspnet", compose)
                self.assertIn("/home/app/.aspnet/DataProtection-Keys", compose)
                self.assertNotIn("./logs/", compose)

        root = read("docker-compose.yml")
        self.assertIn("nexusauth-sso-logs:/app/logs", root)
        self.assertIn("nexusauth-workbench-logs:/app/logs", root)
        webauthn = read("docker-compose.webauthn.yml")
        self.assertIn("webauthnnexusauth-logs:/app/logs", webauthn)

    def test_sso_and_workbench_proxy_networks_are_internal_and_isolated(self) -> None:
        for relative_path in (
            "docker-compose.yml",
            "docker-compose.webauthn.yml",
            "deploy/direct/compose.yml",
        ):
            compose = read(relative_path)
            with self.subTest(compose=relative_path):
                self.assertRegex(
                    compose,
                    r"(?s)sso-proxy:\s+internal: true\s+ipam:\s+config:\s+"
                    r"- subnet: \$\{NEXUSAUTH_SSO_PROXY_SUBNET:-172\.30\.57\.0/28\}",
                )

        root = read("docker-compose.yml")
        self.assertRegex(
            root,
            r"(?s)workbench-proxy:\s+internal: true\s+ipam:\s+config:\s+"
            r"- subnet: \$\{NEXUSAUTH_WORKBENCH_PROXY_SUBNET:-172\.30\.56\.0/28\}",
        )

    def test_direct_deployment_requires_explicit_image_references(self) -> None:
        compose = read("deploy/direct/compose.yml")
        for variable in (
            "NEXUSAUTH_HOST_IMAGE",
            "NEXUSAUTH_WORKBENCH_API_IMAGE",
            "NEXUSAUTH_WORKBENCH_DASHBOARD_IMAGE",
        ):
            self.assertRegex(compose, rf"\$\{{{variable}:\?Set {variable} ")


class DeploymentSecurityDefaultsTests(unittest.TestCase):
    def test_host_source_defaults_are_production_safe_and_development_is_explicit(
        self,
    ) -> None:
        production = read_json("src/NexusAuth.Host/appsettings.json")
        development = read_json("src/NexusAuth.Host/appsettings.Development.json")

        self.assertEqual(production["Security"]["CookieSecurePolicy"], "Always")
        self.assertIs(production["Swagger"]["Enabled"], False)
        self.assertEqual(
            development["Security"]["CookieSecurePolicy"],
            "SameAsRequest",
        )
        self.assertIs(development["Swagger"]["Enabled"], True)

    def test_production_appsettings_require_https_secure_cookies_and_trusted_proxy(
        self,
    ) -> None:
        for relative_path in (
            "docker/host.appsettings.json",
            "docker/webauthn-host.appsettings.json",
            "deploy/direct/sso.appsettings.example.json",
        ):
            with self.subTest(settings=relative_path):
                settings = read_json(relative_path)
                self.assertTrue(settings["Jwt"]["Issuer"].startswith("https://"))
                self.assertEqual(
                    settings["Security"]["CookieSecurePolicy"],
                    "Always",
                )
                self.assertIs(settings["Swagger"]["Enabled"], False)
                self.assertIs(settings["SelfRegistration"]["Enabled"], False)
                self.assertIs(settings["WebAuthn"]["Enabled"], False)
                self.assertIs(
                    settings["ClientIp"]["ForwardedHeadersEnabled"],
                    True,
                )
                self.assertEqual(
                    settings["ClientIp"]["KnownNetworks"],
                    "172.30.57.0/28",
                )
                self.assertEqual(settings["ClientIp"]["KnownProxies"], "")
                self.assertEqual(settings["ClientIp"]["ForwardLimit"], 1)

    def test_local_appsettings_are_explicitly_http_only(self) -> None:
        for relative_path in (
            "docker/host.local.appsettings.json",
            "docker/webauthn-host.local.appsettings.json",
        ):
            with self.subTest(settings=relative_path):
                settings = read_json(relative_path)
                self.assertTrue(settings["Jwt"]["Issuer"].startswith("http://localhost:"))
                self.assertEqual(
                    settings["Security"]["CookieSecurePolicy"],
                    "SameAsRequest",
                )
                self.assertIs(settings["Swagger"]["Enabled"], True)
                self.assertIs(settings["SelfRegistration"]["Enabled"], True)
                self.assertIs(settings["WebAuthn"]["Enabled"], True)
                self.assertIs(
                    settings["ClientIp"]["ForwardedHeadersEnabled"],
                    False,
                )
                self.assertEqual(settings["ClientIp"]["KnownNetworks"], "")

    def test_compose_defaults_to_production_and_local_overlays_are_explicit(
        self,
    ) -> None:
        root = read("docker-compose.yml")
        local = read("docker-compose.local.yml")
        webauthn = read("docker-compose.webauthn.yml")
        webauthn_local = read("docker-compose.webauthn.local.yml")

        self.assertIn(
            "ASPNETCORE_ENVIRONMENT: ${NEXUSAUTH_SSO_ENVIRONMENT:-Production}",
            root,
        )
        self.assertIn(
            ":/app/appsettings.${NEXUSAUTH_SSO_ENVIRONMENT:-Production}.json:ro",
            root,
        )
        self.assertIn("ASPNETCORE_ENVIRONMENT: Development", local)
        self.assertIn(
            "./docker/host.local.appsettings.json:/app/appsettings.Development.json:ro",
            local,
        )
        self.assertIn(
            "ASPNETCORE_ENVIRONMENT: ${WEBAUTHN_NEXUSAUTH_ENVIRONMENT:-Production}",
            webauthn,
        )
        self.assertIn(
            ":/app/appsettings.${WEBAUTHN_NEXUSAUTH_ENVIRONMENT:-Production}.json:ro",
            webauthn,
        )
        self.assertIn("ASPNETCORE_ENVIRONMENT: Development", webauthn_local)
        self.assertIn(
            "./docker/webauthn-host.local.appsettings.json:"
            "/app/appsettings.Development.json:ro",
            webauthn_local,
        )

        for env_file in (
            "deploy/direct/sso.env.example",
            "deploy/direct/workbench.env.example",
        ):
            entries = [
                line
                for line in read(env_file).splitlines()
                if line and not line.startswith("#")
            ]
            self.assertIn("ASPNETCORE_ENVIRONMENT=Production", entries)

    def test_host_swagger_and_cookie_policy_are_environment_gated(self) -> None:
        swagger = read("src/NexusAuth.Host/Swagger/SwaggerConfiguration.cs")
        self.assertIn('EnabledConfigurationKey = "Swagger:Enabled"', swagger)
        self.assertIn("bool.TryParse(configured, out var enabled)", swagger)
        self.assertIn("return environment.IsDevelopment();", swagger)
        self.assertRegex(
            swagger,
            r"if \(!IsEnabled\(environment, configuration\)\)\s+return app;\s+"
            r"app\.UseSwagger\(\);",
        )

        module = read("src/NexusAuth.Host/AppWebModule.cs")
        self.assertIn(
            '"Security:CookieSecurePolicy must be SameAsRequest or Always."',
            module,
        )
        self.assertIn(
            "options.Cookie.SecurePolicy = ResolveCookieSecurePolicy(security.Value)",
            module,
        )


if __name__ == "__main__":
    unittest.main()
