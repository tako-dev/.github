"""Offline validation & behavior tests for tako-dev/.github reusable workflows."""

from __future__ import annotations

import hashlib
import hmac
import http.server
import json
import os
import pathlib
import re
import stat
import subprocess
import tempfile
import threading
import unittest

import yaml

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
ACR_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "acr-build-push.yml"


def load_workflow() -> dict:
    with ACR_WORKFLOW.open(encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def get_step(workflow: dict, step_name: str) -> dict:
    for step in workflow["jobs"]["build-and-push"]["steps"]:
        if step.get("name") == step_name:
            return step
    raise KeyError(f"Step not found: {step_name}")


def parse_kv_file(path: pathlib.Path) -> dict[str, str]:
    result: dict[str, str] = {}
    if not path.exists():
        return result
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            result[k] = v
    return result


class TestAcrWorkflowStaticSafety(unittest.TestCase):
    def setUp(self) -> None:
        self.raw = ACR_WORKFLOW.read_text(encoding="utf-8")
        self.wf = load_workflow()

    def test_workflow_call_contract(self) -> None:
        # PyYAML parses bare `on:` as boolean True
        on_block = self.wf.get("on") or self.wf.get(True)
        self.assertIn("workflow_call", on_block)
        call = on_block["workflow_call"]

        inputs = call["inputs"]
        for required_name in ("image_name",):
            self.assertIn(required_name, inputs)
            self.assertTrue(inputs[required_name].get("required"))

        for expected_input in (
            "registry",
            "namespace",
            "dockerfile",
            "context",
            "platforms",
            "runner",
            "builder",
            "tag",
            "tag_prefix",
            "extra_tags",
            "build_args",
            "inject_version_build_args",
            "push",
            "require_main_ancestor",
            "host_acr_auth_fallback",
            "notify_release",
            "release_mode",
            "release_rep_id",
            "release_webhook_url",
            "release_immediate",
        ):
            self.assertIn(expected_input, inputs, f"missing input {expected_input}")

        secrets = call["secrets"]
        for secret_name in (
            "ALIYUN_REGISTRY_USERNAME",
            "ALIYUN_REGISTRY_PASSWORD",
            "HQ_RELEASE_WEBHOOK_SECRET",
            "N8N_DEPLOY_WEBHOOK",
        ):
            self.assertIn(secret_name, secrets)
            self.assertFalse(
                secrets[secret_name].get("required", False),
                f"secret {secret_name} must be optional to support zero-secret self-hosted & inherit modes",
            )

        outputs = call["outputs"]
        for out_name in ("image", "tag", "digest", "auth_mode", "deployment_id"):
            self.assertIn(out_name, outputs)

        # Public repo must not hardcode a private control-plane webhook URL default.
        self.assertEqual(inputs["release_webhook_url"].get("default"), "")

        # Ephemeral Buildx setup must clean up on self-hosted runners to prevent container/volume leaks.
        setup_step = get_step(self.wf, "Setup ephemeral Buildx")
        self.assertEqual(
            setup_step.get("with", {}).get("cleanup"),
            "${{ runner.environment == 'self-hosted' }}",
        )

    def test_no_direct_expression_injection_in_run_blocks(self) -> None:
        steps = self.wf["jobs"]["build-and-push"]["steps"]
        for step in steps:
            run_script = step.get("run")
            if not run_script:
                continue
            self.assertNotIn(
                "${{",
                run_script,
                f"Step {step.get('name')!r} interpolates GitHub expression directly inside run:",
            )

    def test_public_repo_opsec_hygiene(self) -> None:
        # Public repo must never leak RFC1918 private IPs, private control-plane URLs, or credentials.
        forbidden_patterns = [
            r"\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b",
            r"\b172\.(1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}\b",
            r"\b192\.168\.\d{1,3}\.\d{1,3}\b",
            r"https?://[^\s'\"]+/api/release/webhook",
            r"\bghp_[A-Za-z0-9]{20,}\b",
            r"\bgho_[A-Za-z0-9]{20,}\b",
            r"BEGIN (RSA|OPENSSH|EC) PRIVATE KEY",
        ]
        for file_path in REPO_ROOT.rglob("*"):
            if not file_path.is_file() or ".git" in file_path.parts or "__pycache__" in file_path.parts or file_path == pathlib.Path(__file__).resolve():
                continue
            content = file_path.read_text(encoding="utf-8", errors="ignore")
            for pattern in forbidden_patterns:
                self.assertIsNone(
                    re.search(pattern, content),
                    f"OPSEC violation: pattern {pattern!r} matched in {file_path.relative_to(REPO_ROOT)}",
                )


class TestAcrWorkflowBehavior(unittest.TestCase):
    def setUp(self) -> None:
        self.wf = load_workflow()
        self.tmp = tempfile.TemporaryDirectory()
        self.tmp_path = pathlib.Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _run_step(self, step_name: str, env: dict[str, str], check: bool = True) -> tuple[subprocess.CompletedProcess, dict[str, str], dict[str, str]]:
        step = get_step(self.wf, step_name)
        gh_out = self.tmp_path / f"out_{step_name.replace(' ', '_')}.txt"
        gh_env = self.tmp_path / f"env_{step_name.replace(' ', '_')}.txt"
        gh_sum = self.tmp_path / f"sum_{step_name.replace(' ', '_')}.txt"
        gh_out.write_text("", encoding="utf-8")
        gh_env.write_text("", encoding="utf-8")
        gh_sum.write_text("", encoding="utf-8")

        full_env = os.environ.copy()
        full_env.update(env)
        full_env["GITHUB_OUTPUT"] = str(gh_out)
        full_env["GITHUB_ENV"] = str(gh_env)
        full_env["GITHUB_STEP_SUMMARY"] = str(gh_sum)
        full_env["RUNNER_TEMP"] = str(self.tmp_path)

        proc = subprocess.run(
            ["bash", "-e", "-o", "pipefail", "-c", step["run"]],
            env=full_env,
            capture_output=True,
            text=True,
            check=False,
        )
        if check and proc.returncode != 0:
            self.fail(f"Step {step_name} failed ({proc.returncode}):\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
        return proc, parse_kv_file(gh_out), parse_kv_file(gh_env)

    def test_meta_auto_tag_and_validation(self) -> None:
        base_env = {
            "INPUT_REGISTRY": "registry.cn-hongkong.aliyuncs.com",
            "INPUT_NAMESPACE": "shiroha",
            "INPUT_IMAGE_NAME": "tako-hub",
            "INPUT_TAG": "",
            "INPUT_TAG_PREFIX": "hub",
            "INPUT_EXTRA_TAGS": "latest, stable",
            "INPUT_PLATFORMS": "linux/amd64",
            "INPUT_BUILDER": "tako-ci",
            "INPUT_RELEASE_MODE": "hq-signed",
            "INPUT_RELEASE_REP_ID": "",
            "INPUT_CACHE_SCOPE": "",
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_REF_NAME": "main",
            "GITHUB_SHA": "6603f3e1234567890abcdef1234567890abcdef1",
        }
        _, out, _ = self._run_step("Validate inputs and resolve tag", base_env)
        self.assertRegex(out["tag"], r"^hub-\d{8}-\d{4}-g6603f3e$")
        self.assertEqual(out["image"], f"registry.cn-hongkong.aliyuncs.com/shiroha/tako-hub:{out['tag']}")
        self.assertEqual(out["extra_tags"], "latest,stable")
        self.assertEqual(out["rep_id"], "tako-hub")

        # Tag ref takes precedence when explicit tag is empty
        tag_env = dict(base_env, GITHUB_REF="refs/tags/kiro-20261224-0300", GITHUB_REF_NAME="kiro-20261224-0300")
        _, out2, _ = self._run_step("Validate inputs and resolve tag", tag_env)
        self.assertEqual(out2["tag"], "kiro-20261224-0300")

        # Shell injection payload in image_name is rejected
        bad_env = dict(base_env, INPUT_IMAGE_NAME="tako-hub;rm -rf /")
        proc, _, _ = self._run_step("Validate inputs and resolve tag", bad_env, check=False)
        self.assertNotEqual(proc.returncode, 0)

    def test_auth_secrets_creates_isolated_config_preserving_buildx_and_plugins_symlinks(self) -> None:
        fake_home = self.tmp_path / "home"
        buildx_dir = fake_home / ".docker" / "buildx" / "instances"
        buildx_dir.mkdir(parents=True)
        marker = buildx_dir / "tako-ci"
        marker.write_text('{"Name":"tako-ci"}', encoding="utf-8")

        plugins_dir = fake_home / ".docker" / "cli-plugins"
        plugins_dir.mkdir(parents=True)
        plugin_marker = plugins_dir / "docker-buildx"
        plugin_marker.write_text("#!/bin/sh\n", encoding="utf-8")

        fake_bin = self.tmp_path / "bin"
        fake_bin.mkdir()
        docker_log = self.tmp_path / "docker.log"
        docker_shim = fake_bin / "docker"
        docker_shim.write_text(
            f"#!/usr/bin/env bash\n"
            f"cat >/dev/null\n"
            f"echo \"DOCKER_CONFIG=$DOCKER_CONFIG ARGS=$*\" >> {docker_log}\n",
            encoding="utf-8",
        )
        docker_shim.chmod(0o755)

        _, out, env_out = self._run_step(
            "Configure ACR authentication",
            {
                "HOME": str(fake_home),
                "PATH": f"{fake_bin}:{os.environ['PATH']}",
                "SHOULD_PUSH": "true",
                "REGISTRY": "registry.cn-hongkong.aliyuncs.com",
                "RUNNER_ENV": "self-hosted",
                "HOST_FALLBACK": "true",
                "ACR_USER": "test-user",
                "ACR_PASS": "test-pass-never-logged",
            },
        )
        self.assertEqual(out["auth_mode"], "secrets")
        tmp_cfg = pathlib.Path(env_out["ACR_TMP_DOCKER_CONFIG"])
        self.assertTrue(tmp_cfg.is_dir())
        self.assertEqual(stat.S_IMODE(tmp_cfg.stat().st_mode), 0o700)
        self.assertTrue((tmp_cfg / "buildx").is_symlink())
        self.assertTrue((tmp_cfg / "buildx" / "instances" / "tako-ci").is_file())
        self.assertTrue((tmp_cfg / "cli-plugins").is_symlink())
        self.assertTrue((tmp_cfg / "cli-plugins" / "docker-buildx").is_file())

        # Cleanup step removes temp dir without touching real ~/.docker/buildx or cli-plugins targets
        self._run_step("Cleanup isolated Docker config", {"ACR_TMP_DOCKER_CONFIG": str(tmp_cfg)})
        self.assertFalse(tmp_cfg.exists())
        self.assertTrue(marker.is_file(), "Cleanup must NOT delete ~/.docker/buildx target")
        self.assertTrue(plugin_marker.is_file(), "Cleanup must NOT delete ~/.docker/cli-plugins target")

    def test_auth_self_hosted_cred_helper_and_legacy_config_without_secrets(self) -> None:
        registry = "registry.cn-hongkong.aliyuncs.com"
        fake_bin = self.tmp_path / "helper_bin"
        fake_bin.mkdir()
        for helper_bin_name in ("docker-credential-tako-acr", "docker-credential-desktop.exe"):
            p = fake_bin / helper_bin_name
            p.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            p.chmod(0o755)

        for label, cfg_obj, expected_mode in [
            ("credHelpers", {"credHelpers": {registry: "tako-acr"}}, "host-cred-helper"),
            ("credsStore", {"credsStore": "desktop.exe"}, "host-creds-store"),
            ("auths", {"auths": {registry: {"auth": "c2VjcmV0LW5ldmVyLXByaW50ZWQ="}}}, "host-docker-config"),
        ]:
            with self.subTest(case=label):
                home = self.tmp_path / f"home_{label}"
                docker_dir = home / ".docker"
                docker_dir.mkdir(parents=True)
                (docker_dir / "config.json").write_text(json.dumps(cfg_obj), encoding="utf-8")

                proc, out, _ = self._run_step(
                    "Configure ACR authentication",
                    {
                        "HOME": str(home),
                        "DOCKER_CONFIG": str(docker_dir),
                        "PATH": f"{fake_bin}:{os.environ['PATH']}",
                        "SHOULD_PUSH": "true",
                        "REGISTRY": registry,
                        "RUNNER_ENV": "self-hosted",
                        "HOST_FALLBACK": "true",
                        "ACR_USER": "",
                        "ACR_PASS": "",
                    },
                )
                self.assertEqual(out["auth_mode"], expected_mode)
                self.assertNotIn("c2VjcmV0LW5ldmVyLXByaW50ZWQ=", proc.stdout + proc.stderr)

    def test_auth_self_hosted_missing_helper_binary_fails_fast(self) -> None:
        registry = "registry.cn-hongkong.aliyuncs.com"
        for label, cfg_obj, expected_bin in [
            ("credHelpers", {"credHelpers": {registry: "nonexistent-acr-helper"}}, "docker-credential-nonexistent-acr-helper"),
            ("credsStore", {"credsStore": "nonexistent-store"}, "docker-credential-nonexistent-store"),
        ]:
            with self.subTest(case=label):
                home = self.tmp_path / f"home_missing_{label}"
                docker_dir = home / ".docker"
                docker_dir.mkdir(parents=True)
                (docker_dir / "config.json").write_text(json.dumps(cfg_obj), encoding="utf-8")

                proc, _, _ = self._run_step(
                    "Configure ACR authentication",
                    {
                        "HOME": str(home),
                        "DOCKER_CONFIG": str(docker_dir),
                        "SHOULD_PUSH": "true",
                        "REGISTRY": registry,
                        "RUNNER_ENV": "self-hosted",
                        "HOST_FALLBACK": "true",
                        "ACR_USER": "",
                        "ACR_PASS": "",
                    },
                    check=False,
                )
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn(expected_bin, proc.stderr)

    def test_auth_rejects_github_hosted_without_secrets_and_partial_secrets(self) -> None:
        home = self.tmp_path / "home_gha"
        (home / ".docker").mkdir(parents=True)
        (home / ".docker" / "config.json").write_text(
            json.dumps({"credHelpers": {"registry.cn-hongkong.aliyuncs.com": "tako-acr"}}),
            encoding="utf-8",
        )
        # GitHub-hosted runner MUST NOT fall back to host config
        proc, _, _ = self._run_step(
            "Configure ACR authentication",
            {
                "HOME": str(home),
                "SHOULD_PUSH": "true",
                "REGISTRY": "registry.cn-hongkong.aliyuncs.com",
                "RUNNER_ENV": "github-hosted",
                "HOST_FALLBACK": "true",
                "ACR_USER": "",
                "ACR_PASS": "",
            },
            check=False,
        )
        self.assertNotEqual(proc.returncode, 0)

        # Partial secrets rejected
        proc2, _, _ = self._run_step(
            "Configure ACR authentication",
            {
                "HOME": str(home),
                "SHOULD_PUSH": "true",
                "REGISTRY": "registry.cn-hongkong.aliyuncs.com",
                "RUNNER_ENV": "self-hosted",
                "HOST_FALLBACK": "true",
                "ACR_USER": "only-user",
                "ACR_PASS": "",
            },
            check=False,
        )
        self.assertNotEqual(proc2.returncode, 0)

    def test_build_step_uses_persistent_builder_and_parses_digest(self) -> None:
        fake_bin = self.tmp_path / "bin_build"
        fake_bin.mkdir()
        captured = self.tmp_path / "build_argv.txt"
        docker_shim = fake_bin / "docker"
        docker_shim.write_text(
            f"""#!/usr/bin/env python3
import json, sys
argv = sys.argv[1:]
open({str(captured)!r}, "w", encoding="utf-8").write("\\n".join(argv))
if "--metadata-file" in argv:
    idx = argv.index("--metadata-file")
    meta_path = argv[idx + 1]
    json.dump({{"containerimage.digest": "sha256:deadbeef1234"}}, open(meta_path, "w", encoding="utf-8"))
""",
            encoding="utf-8",
        )
        docker_shim.chmod(0o755)

        _, out, _ = self._run_step(
            "Build and push image",
            {
                "PATH": f"{fake_bin}:{os.environ['PATH']}",
                "FULL_REPO": "registry.cn-hongkong.aliyuncs.com/shiroha/tako-hub",
                "TAG": "hub-20261224-0300-g6603f3e",
                "EXTRA_TAGS": "latest",
                "PLATFORMS": "linux/amd64",
                "DOCKERFILE": "Dockerfile",
                "CONTEXT": ".",
                "BUILD_ARGS_RAW": "# comment\nFOO=bar\nBAZ=123",
                "INJECT_VERSION_ARGS": "true",
                "SHOULD_PUSH": "true",
                "PROVENANCE": "false",
                "SBOM": "false",
                "USE_PERSISTENT_BUILDER": "true",
                "BUILDER_NAME": "tako-ci",
                "RUNNER_ENV": "self-hosted",
                "USE_GHA_CACHE": "true",
                "CACHE_SCOPE": "tako-hub",
                "GITHUB_SHA": "6603f3e1234567890",
            },
        )
        argv = captured.read_text(encoding="utf-8").splitlines()
        self.assertIn("--builder", argv)
        self.assertIn("tako-ci", argv)
        self.assertIn("--push", argv)
        self.assertIn("FOO=bar", argv)
        self.assertIn("DEPLOYMENT_VERSION=hub-20261224-0300-g6603f3e", argv)
        self.assertIn("registry.cn-hongkong.aliyuncs.com/shiroha/tako-hub:latest", argv)
        self.assertEqual(out["digest"], "sha256:deadbeef1234")

    def test_hq_signed_release_webhook_signature(self) -> None:
        secret = "unit-test-webhook-signing-secret"
        received: dict = {}

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length)
                received["headers"] = dict(self.headers)
                received["body"] = body
                resp = json.dumps(
                    {"ok": True, "deployment": {"deployment_id": "rel_test123", "state": "queued", "mode": "blue_green"}}
                ).encode("utf-8")
                self.send_response(202)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

            def log_message(self, format: str, *args: object) -> None:
                return

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            _, out, _ = self._run_step(
                "Trigger release notification",
                {
                    "RELEASE_MODE": "hq-signed",
                    "REP_ID": "tako-hub",
                    "TAG": "hub-20261224-0300-g6603f3e",
                    "HQ_RELEASE_WEBHOOK_URL": f"http://127.0.0.1:{port}/api/release/webhook",
                    "HQ_RELEASE_WEBHOOK_SECRET": secret,
                    "N8N_DEPLOY_WEBHOOK": "",
                    "IMMEDIATE": "true",
                    "GITHUB_SHA": "6603f3e1234567890",
                    "GITHUB_ACTOR": "tester",
                },
            )
        finally:
            server.shutdown()
            server.server_close()

        self.assertEqual(out["deployment_id"], "rel_test123")
        self.assertEqual(out["deployment_state"], "queued")
        self.assertEqual(out["deployment_mode"], "blue_green")

        ts = received["headers"]["X-Release-Timestamp"]
        nonce = received["headers"]["X-Release-Nonce"]
        sig = received["headers"]["X-Release-Signature"]
        body_sha = hashlib.sha256(received["body"]).hexdigest()
        expected = "v1=" + hmac.new(secret.encode(), f"{ts}.{nonce}.{body_sha}".encode(), hashlib.sha256).hexdigest()
        self.assertEqual(sig, expected)
        payload = json.loads(received["body"].decode("utf-8"))
        self.assertEqual(payload["rep_id"], "tako-hub")
        self.assertTrue(payload["immediate"])

    def test_build_step_dry_run_and_gha_cache_fallback(self) -> None:
        fake_bin = self.tmp_path / "bin_dry"
        fake_bin.mkdir()
        captured = self.tmp_path / "dry_argv.txt"
        docker_shim = fake_bin / "docker"
        docker_shim.write_text(
            f"""#!/usr/bin/env python3
import sys
open({str(captured)!r}, "w", encoding="utf-8").write("\\n".join(sys.argv[1:]))
""",
            encoding="utf-8",
        )
        docker_shim.chmod(0o755)

        _, out, _ = self._run_step(
            "Build and push image",
            {
                "PATH": f"{fake_bin}:{os.environ['PATH']}",
                "FULL_REPO": "registry.cn-hongkong.aliyuncs.com/shiroha/tako-hub",
                "TAG": "hub-20261224-0300-g6603f3e",
                "EXTRA_TAGS": "latest",
                "PLATFORMS": "linux/amd64",
                "DOCKERFILE": "Dockerfile",
                "CONTEXT": ".",
                "BUILD_ARGS_RAW": "",
                "INJECT_VERSION_ARGS": "false",
                "SHOULD_PUSH": "false",
                "PROVENANCE": "false",
                "SBOM": "false",
                "USE_PERSISTENT_BUILDER": "false",
                "BUILDER_NAME": "tako-ci",
                "RUNNER_ENV": "github-hosted",
                "USE_GHA_CACHE": "true",
                "CACHE_SCOPE": "tako-hub",
                "GITHUB_SHA": "6603f3e1234567890",
            },
        )
        argv = captured.read_text(encoding="utf-8").splitlines()
        self.assertNotIn("--push", argv)
        self.assertNotIn("--builder", argv)
        self.assertIn("--cache-from=type=gha,scope=tako-hub", argv)
        self.assertIn("--cache-to=type=gha,mode=max,scope=tako-hub", argv)
        self.assertEqual(out["digest"], "")

    def test_auth_self_hosted_missing_config_fails_with_hint(self) -> None:
        empty_home = self.tmp_path / "home_empty"
        empty_home.mkdir()
        proc, _, _ = self._run_step(
            "Configure ACR authentication",
            {
                "HOME": str(empty_home),
                "DOCKER_CONFIG": str(empty_home / ".docker"),
                "SHOULD_PUSH": "true",
                "REGISTRY": "registry.cn-hongkong.aliyuncs.com",
                "RUNNER_ENV": "self-hosted",
                "HOST_FALLBACK": "true",
                "ACR_USER": "",
                "ACR_PASS": "",
            },
            check=False,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("host Docker config not found", proc.stderr)

    def test_n8n_legacy_release_webhook(self) -> None:
        received: dict = {}

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                received["body"] = self.rfile.read(length)
                resp = b'{"ok":true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

            def log_message(self, format: str, *args: object) -> None:
                return

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            _, out, _ = self._run_step(
                "Trigger release notification",
                {
                    "RELEASE_MODE": "n8n-legacy",
                    "REP_ID": "devpool",
                    "TAG": "dp-20261224-0300",
                    "HQ_RELEASE_WEBHOOK_URL": "",
                    "HQ_RELEASE_WEBHOOK_SECRET": "",
                    "N8N_DEPLOY_WEBHOOK": f"http://127.0.0.1:{port}/webhook/deploy",
                    "IMMEDIATE": "false",
                    "GITHUB_SHA": "6603f3e1234567890",
                    "GITHUB_ACTOR": "tester",
                },
            )
        finally:
            server.shutdown()
            server.server_close()

        payload = json.loads(received["body"].decode("utf-8"))
        self.assertEqual(payload, {"rep_id": "devpool", "rep_url": "dp-20261224-0300"})
        self.assertEqual(out["deployment_mode"], "n8n-legacy")

    def test_hq_signed_release_webhook_requires_explicit_url(self) -> None:
        proc, _, _ = self._run_step(
            "Trigger release notification",
            {
                "RELEASE_MODE": "hq-signed",
                "REP_ID": "tako-hub",
                "TAG": "hub-20261224-0300-g6603f3e",
                "HQ_RELEASE_WEBHOOK_URL": "",
                "HQ_RELEASE_WEBHOOK_SECRET": "unit-test-secret",
                "N8N_DEPLOY_WEBHOOK": "",
                "IMMEDIATE": "false",
                "GITHUB_SHA": "6603f3e1234567890",
                "GITHUB_ACTOR": "tester",
            },
            check=False,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("release_webhook_url is required", proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()
