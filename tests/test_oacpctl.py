import copy
import gc
import io
import json
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from http.server import ThreadingHTTPServer
from pathlib import Path

# Add examples/ to import path
EXAMPLES_DIR = Path(__file__).resolve().parents[1] / "examples"
sys.path.insert(0, str(EXAMPLES_DIR))

import oacpctl
import poc_control_plane as oacp

ROOT_SESSION_TEMPLATE = copy.deepcopy(oacp.SESSIONS["jti-root-001"])


class TestOACPCtl(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.orig_db_path = oacp.DB_PATH
        self.orig_key_path = oacp.KEY_PATH
        self.orig_signing_key = oacp.SIGNING_KEY

        oacp.DB_PATH = Path(self.tmpdir.name) / "test_oacpctl_state.db"
        oacp.KEY_PATH = Path(self.tmpdir.name) / ".test_oacpctl_key"
        oacp.SIGNING_KEY = b"unit-test-signing-key-32-bytes!!"

        self.initial_root = copy.deepcopy(ROOT_SESSION_TEMPLATE)
        self.initial_root["token"] = oacp.mint_signed_token({
            "jti": "jti-root-001",
            "sub": self.initial_root["workloadUri"],
            "prf": [],
            "exp": int((datetime.now(timezone.utc) + timedelta(minutes=15)).timestamp()),
        })
        oacp.SESSIONS.clear()
        oacp.SESSIONS["jti-root-001"] = self.initial_root
        oacp.REVOKED_JTIS.clear()
        oacp.APPROVALS.clear()
        oacp.SESSION_APPROVALS.clear()
        oacp.AUDIT_LOG.clear()
        oacp.init_db()

        class QuietHandler(oacp.OACPHandler):
            def log_message(self, format, *args):  # noqa: A002
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), QuietHandler)
        port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{port}"
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def tearDown(self):
        oacp.DB_PATH = self.orig_db_path
        oacp.KEY_PATH = self.orig_key_path
        oacp.SIGNING_KEY = self.orig_signing_key
        gc.collect()
        self.tmpdir.cleanup()

    def _run_cli(self, *args: str) -> tuple[int, str]:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = oacpctl.main(["--url", self.base_url, *args])
        return code, buf.getvalue()

    def test_sessions_list_mint_and_revoke_json(self):
        code, out = self._run_cli("--json", "sessions", "list")
        self.assertEqual(code, 0)
        sessions = json.loads(out)["sessions"]
        self.assertTrue(any(s["jti"] == "jti-root-001" for s in sessions))

        code, out = self._run_cli("--json", "sessions", "mint")
        self.assertEqual(code, 0)
        new_jti = json.loads(out)["jti"]

        code, out = self._run_cli("--json", "revoke", new_jti, "--reason", "CLI test")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["status"], "REVOKED")

    def test_sessions_delegate_with_caps_file(self):
        caps_file = Path(self.tmpdir.name) / "caps.json"
        caps_file.write_text(
            json.dumps([
                {
                    "id": "narrow-read",
                    "resource": "fs:///workspace/project-a/docs/**",
                    "actions": ["fs:read"],
                    "onViolation": "DENY",
                }
            ]),
            encoding="utf-8",
        )
        parent_token = oacp.SESSIONS["jti-root-001"]["token"]
        code, out = self._run_cli(
            "--json",
            "sessions",
            "delegate",
            "--parent-token",
            parent_token,
            "--caps",
            str(caps_file),
        )
        self.assertEqual(code, 0)
        child = json.loads(out)
        self.assertEqual(child["delegationDepth"], 1)
        self.assertIn("token", child)

    def test_approvals_list_and_audit_limit(self):
        code, out = self._run_cli("--json", "approvals", "list")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["approvals"], [])

        oacp.record_audit(
            "oacp://local/agent/test",
            ["jti-root-001"],
            "fs:read",
            "fs:///workspace/project-a/a.txt",
            "ALLOW",
            "event 1",
        )
        oacp.record_audit(
            "oacp://local/agent/test",
            ["jti-root-001"],
            "fs:read",
            "fs:///workspace/project-a/b.txt",
            "ALLOW",
            "event 2",
        )
        code, out = self._run_cli("--json", "audit", "--limit", "1")
        self.assertEqual(code, 0)
        self.assertEqual(len(json.loads(out)["events"]), 1)

    def test_manifest_validate_missing_file_returns_nonzero(self):
        code, _ = self._run_cli("manifest", "validate", str(Path(self.tmpdir.name) / "missing.json"))
        self.assertNotEqual(code, 0)


if __name__ == "__main__":
    unittest.main()