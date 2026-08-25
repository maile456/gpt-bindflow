from __future__ import annotations

import base64
import io
import json
import logging
import subprocess
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import patch


APP_ROOT = Path(__file__).resolve().parents[1]
if str(APP_ROOT) not in sys.path:
    sys.path.insert(0, str(APP_ROOT))

import server  # noqa: E402
from backend_runtime import db, pipeline_ops  # noqa: E402
from backend_runtime.log_safety import setup_app_logging  # noqa: E402


SOURCE_EMAIL = "source@example.invalid"
REPLACEMENT_EMAIL = "replacement@example.invalid"
PASSWORD = "Correct-Horse-42"
TOTP_SECRET = "JBSWY3DPEHPK3PXP"
CHANGE_URL = "https://mail.example.invalid/latest"
LOGIN_TEXT = f"{SOURCE_EMAIL}----{PASSWORD}----{TOTP_SECRET}"
CHANGE_TEXT = f"{REPLACEMENT_EMAIL}----{CHANGE_URL}"
ACCOUNT_ID = "acct_test_0123456789"
DEVICE_ID = "11111111-2222-4333-8444-555555555555"


def _jwt(payload: dict[str, object]) -> str:
    def encode(value: dict[str, object]) -> str:
        raw = json.dumps(value, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    return f"{encode({'alg': 'none', 'typ': 'JWT'})}.{encode(payload)}.fixture"


ACCESS_TOKEN = _jwt({
    "https://api.openai.com/auth": {
        "chatgpt_account_id": ACCOUNT_ID,
    },
    "https://api.openai.com/profile": {
        "email": SOURCE_EMAIL,
    },
})


class StandaloneRuntimeTests(unittest.TestCase):
    @staticmethod
    def _wait_for_run(run_id: str, timeout: float = 5.0) -> dict[str, object]:
        deadline = time.time() + timeout
        snapshot = None
        while time.time() < deadline:
            snapshot = pipeline_ops.get_run(run_id)
            if snapshot and snapshot.get("finished_at"):
                return snapshot
            time.sleep(0.02)
        raise AssertionError(f"pipeline run did not finish: {run_id}; last={snapshot!r}")

    def test_launcher_and_server_have_no_parent_backend_reference(self) -> None:
        launcher = (APP_ROOT / "run.ps1").read_text(encoding="utf-8-sig")
        server_source = (APP_ROOT / "server.py").read_text(encoding="utf-8")
        runtime_source = (APP_ROOT / "backend_runtime" / "pipeline_ops.py").read_text(encoding="utf-8")
        self.assertNotIn("python-register", launcher)
        self.assertNotIn("127.0.0.1:8765", launcher)
        self.assertNotIn("::1", launcher)
        self.assertNotIn("EMAIL_CHANGE_BACKEND", server_source)
        self.assertNotIn("_backend_request", server_source)
        self.assertNotIn("sys.path.insert", server_source)
        self.assertNotIn("sys.path.insert", runtime_source)

    def test_runtime_assets_are_packaged_without_vendor_dependency(self) -> None:
        required = (
            "requirements.txt",
            "backend_runtime/auth_flow.py",
            "backend_runtime/exporter.py",
            "backend_runtime/openai_sentinel_quickjs.js",
            "backend_runtime/pipeline_ops.py",
            "backend_runtime/proxy_config.py",
            "tools/account_pipeline.py",
            "tools/codex_protocol_login.py",
        )
        self.assertTrue(all((APP_ROOT / item).is_file() for item in required))
        tool_sources = "\n".join(
            (APP_ROOT / "tools" / name).read_text(encoding="utf-8")
            for name in ("account_pipeline.py", "codex_protocol_login.py")
        )
        self.assertNotIn("codex_protocol_runtime", tool_sources)
        self.assertNotIn("vendor/", tool_sources.replace("\\", "/"))

    def test_health_reports_embedded_runtime(self) -> None:
        self.assertEqual(server.standalone_health(), {
            "ok": True,
            "service": "standalone-email-change",
            "backend_ok": True,
            "runtime": "embedded",
        })

    def test_runtime_imports_resolve_inside_application(self) -> None:
        modules = (
            server.pipeline_ops,
            server.pipeline_ops.core,
            server.pipeline_ops.account_ops,
        )
        for module in modules:
            path = Path(module.__file__).resolve()
            self.assertTrue(path.is_relative_to(APP_ROOT), str(path))

        probe = (
            "import sys; "
            f"sys.path.insert(0, {str(APP_ROOT)!r}); "
            "from backend_runtime import pipeline_ops; "
            "print(pipeline_ops.__file__)"
        )
        completed = subprocess.run(
            [sys.executable, "-I", "-B", "-c", probe],
            cwd=APP_ROOT.parent,
            text=True,
            capture_output=True,
            timeout=20,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertTrue(Path(completed.stdout.strip()).resolve().is_relative_to(APP_ROOT))

    def test_totp_normalizer_accepts_raw_and_otpauth_input(self) -> None:
        self.assertEqual(db.normalize_totp_secret("jbsw-y3dp ehpk_3pxp"), TOTP_SECRET)
        self.assertEqual(
            db.normalize_totp_secret(
                f"otpauth://totp/Test?issuer=Example&secret={TOTP_SECRET}"
            ),
            TOTP_SECRET,
        )

    def test_jwt_session_extracts_account_id(self) -> None:
        session = pipeline_ops._session_from_credential({
            "access_token": ACCESS_TOKEN,
            "device_id": DEVICE_ID,
        }, SOURCE_EMAIL)
        self.assertIsNotNone(session)
        self.assertEqual(session["account_id"], ACCOUNT_ID)
        self.assertEqual(session["device_id"], DEVICE_ID)
        self.assertEqual(pipeline_ops.core.validate_session(session), [])

    def test_pipeline_validation_preserves_login_change_pair(self) -> None:
        options = pipeline_ops.validate_payload({
            "mode": "dry-run",
            "stages": ["change", "login"],
            "login_mailboxes": LOGIN_TEXT,
            "change_mailboxes": CHANGE_TEXT,
            "concurrency": 1,
        })
        self.assertEqual(options["stages"], ("login", "change"))
        self.assertEqual(options["login"][0].email, SOURCE_EMAIL)
        self.assertEqual(options["change"][0].email, REPLACEMENT_EMAIL)

    def test_dry_run_reaches_terminal_state_without_parent_service(self) -> None:
        started = pipeline_ops.start_run({
            "mode": "dry-run",
            "stages": ["login", "change"],
            "login_mailboxes": LOGIN_TEXT,
            "change_mailboxes": CHANGE_TEXT,
            "concurrency": 1,
            "otp_timeout": 10,
            "poll_interval": 0.5,
            "timeout": 5,
        })
        snapshot = self._wait_for_run(started["run_id"])
        self.assertEqual(snapshot["state"], "done")
        self.assertEqual(snapshot["failed"], 0)
        self.assertEqual(snapshot["results"][0]["status"], "planned")
        self.assertEqual(
            list(snapshot["results"][0]["stages"]),
            ["login", "change"],
        )

    def test_fake_execute_runs_login_then_change_without_secret_leakage(self) -> None:
        captured: dict[str, object] = {}

        def fake_login(item, *, proxy, otp_timeout, progress, persist_credentials):
            self.assertFalse(persist_credentials)
            progress(
                "login",
                f"password={item['password']} totp={item['totp_secret']} "
                f"url={item['otp_url']} Bearer {ACCESS_TOKEN}",
                status="running",
            )
            return {
                "access_token": ACCESS_TOKEN,
                "device_id": DEVICE_ID,
                "cookie_header": f"oai-did={DEVICE_ID}; session_token=fixture-cookie-secret",
            }

        def fake_change(
            source,
            replacement,
            session,
            otp_provider,
            proxy,
            timeout,
            allow_untimestamped_otp,
            reauth_callback=None,
        ):
            captured["source"] = source.email
            captured["replacement"] = replacement.email
            captured["session"] = dict(session or {})
            return {"ok": True, "status": "changed", "success": True}

        with (
            patch.object(
                pipeline_ops.account_ops,
                "_login_imported_account",
                side_effect=fake_login,
            ),
            patch.object(pipeline_ops.core, "run_change_email", side_effect=fake_change),
        ):
            started = pipeline_ops.start_run({
                "mode": "execute",
                "stages": ["login", "change"],
                "login_mailboxes": LOGIN_TEXT,
                "change_mailboxes": CHANGE_TEXT,
                "concurrency": 1,
                "otp_timeout": 10,
                "poll_interval": 0.5,
                "timeout": 5,
                "export_format": "none",
                "access_token_export": False,
            })
            snapshot = self._wait_for_run(started["run_id"])

        self.assertEqual(snapshot["state"], "done")
        self.assertEqual(snapshot["succeeded"], 1)
        self.assertEqual(snapshot["failed"], 0)
        stages = snapshot["results"][0]["stages"]
        self.assertEqual(stages["login"]["status"], "ok")
        self.assertEqual(stages["change"]["status"], "ok")
        self.assertEqual(stages["change"]["result"]["status"], "changed")
        self.assertEqual(captured["source"], SOURCE_EMAIL)
        self.assertEqual(captured["replacement"], REPLACEMENT_EMAIL)
        session = captured["session"]
        self.assertEqual(session["account_id"], ACCOUNT_ID)
        self.assertEqual(pipeline_ops.core.validate_session(session), [])

        internal_run = pipeline_ops._runs[started["run_id"]]
        log_text = Path(internal_run.log_path).read_text(encoding="utf-8")
        public_text = json.dumps(snapshot, ensure_ascii=False) + log_text
        for secret in (
            SOURCE_EMAIL,
            REPLACEMENT_EMAIL,
            PASSWORD,
            TOTP_SECRET,
            CHANGE_URL,
            ACCESS_TOKEN,
            "fixture-cookie-secret",
        ):
            self.assertNotIn(secret, public_text)

    def test_application_logging_filter_redacts_credentials(self) -> None:
        root = logging.getLogger()
        old_handlers = list(root.handlers)
        old_level = root.level
        stream = io.StringIO()
        try:
            setup_app_logging(stream=stream)
            logging.getLogger("standalone-test").warning(
                "password=%s otp=%s Bearer %s",
                PASSWORD,
                "654321",
                ACCESS_TOKEN,
            )
        finally:
            for handler in list(root.handlers):
                root.removeHandler(handler)
            for handler in old_handlers:
                root.addHandler(handler)
            root.setLevel(old_level)
        output = stream.getvalue()
        self.assertNotIn(PASSWORD, output)
        self.assertNotIn("654321", output)
        self.assertNotIn(ACCESS_TOKEN, output)
        self.assertIn("[hidden]", output)

    def test_server_submits_directly_to_embedded_pipeline(self) -> None:
        expected = {
            "ok": True,
            "run_id": "20260825-120000-abcdef12",
            "state": "queued",
            "total": 1,
        }
        with patch.object(server.pipeline_ops, "start_run", return_value=expected) as start:
            public = server.start_pipeline({
                "login_mailboxes": LOGIN_TEXT,
                "change_mailboxes": CHANGE_TEXT,
                "concurrency": 1,
            })
        self.assertEqual(public, expected)
        submitted = start.call_args.args[0]
        self.assertEqual(submitted["stages"], ["login", "change"])
        self.assertEqual(submitted["mode"], "execute")


if __name__ == "__main__":
    unittest.main()
