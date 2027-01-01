import copy
import gc
import json
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import ThreadingHTTPServer
from pathlib import Path

# Add examples/ to import path
EXAMPLES_DIR = Path(__file__).resolve().parents[1] / "examples"
sys.path.insert(0, str(EXAMPLES_DIR))

import poc_control_plane as oacp

# Capture the default root session once before any test mutates oacp.SESSIONS
ROOT_SESSION_TEMPLATE = copy.deepcopy(oacp.SESSIONS["jti-root-001"])


class TestOACPCoreInvariants(unittest.TestCase):
    def setUp(self):
        # Isolate SQLite DB and signing key inside a temp directory
        self.tmpdir = tempfile.TemporaryDirectory()
        self.orig_db_path = oacp.DB_PATH
        self.orig_key_path = oacp.KEY_PATH
        self.orig_signing_key = oacp.SIGNING_KEY

        oacp.DB_PATH = Path(self.tmpdir.name) / "test_oacp_state.db"
        oacp.KEY_PATH = Path(self.tmpdir.name) / ".test_oacp_key"
        oacp.SIGNING_KEY = b"unit-test-signing-key-32-bytes!!"

        # Reset in-memory state cleanly for each test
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

    def tearDown(self):
        oacp.DB_PATH = self.orig_db_path
        oacp.KEY_PATH = self.orig_key_path
        oacp.SIGNING_KEY = self.orig_signing_key
        gc.collect()
        self.tmpdir.cleanup()

    def _start_server(self):
        """Spin up an ephemeral local HTTP server on an OS-assigned port."""
        server = ThreadingHTTPServer(("127.0.0.1", 0), oacp.OACPHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return f"http://127.0.0.1:{port}"

    def _post_json(
        self,
        base_url: str,
        path: str,
        payload: dict,
        headers: dict | None = None,
    ) -> tuple[int, dict]:
        req_headers = {"Content-Type": "application/json"}
        if headers:
            req_headers.update(headers)
        req = urllib.request.Request(
            f"{base_url}{path}",
            data=json.dumps(payload).encode("utf-8"),
            headers=req_headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode("utf-8"))

    def _get_json(
        self,
        base_url: str,
        path: str,
        headers: dict | None = None,
    ) -> tuple[int, dict]:
        req = urllib.request.Request(
            f"{base_url}{path}",
            headers=headers or {},
            method="GET",
        )
        try:
            with urllib.request.urlopen(req) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode("utf-8"))

    # --- Unit Tests ---

    def test_token_signing_and_tamper_rejection(self):
        token = oacp.mint_signed_token({
            "jti": "jti-test-1",
            "sub": "oacp://local/agent/test",
            "prf": [],
            "exp": int((datetime.now(timezone.utc) + timedelta(minutes=5)).timestamp()),
        })
        claims, err = oacp.verify_signed_token(token)
        self.assertIsNone(err)
        self.assertEqual(claims["jti"], "jti-test-1")

        # Tamper with the signature
        tampered = token[:-1] + ("A" if token[-1] != "A" else "B")
        claims, err = oacp.verify_signed_token(tampered)
        self.assertIsNone(claims)
        self.assertIn("Invalid token signature", err)

    def test_monotonic_attenuation(self):
        parent_caps = [
            {
                "id": "workspace-read",
                "resource": "fs:///workspace/project-a/**",
                "actions": ["fs:read"],
            }
        ]
        # Valid narrower subset
        ok, err = oacp.is_attenuated_subset(
            [{"resource": "fs:///workspace/project-a/sub/file.txt", "actions": ["fs:read"]}],
            parent_caps,
        )
        self.assertTrue(ok)
        self.assertIsNone(err)

        # Invalid: wider action
        ok, err = oacp.is_attenuated_subset(
            [{"resource": "fs:///workspace/project-a/file.txt", "actions": ["fs:write"]}],
            parent_caps,
        )
        self.assertFalse(ok)
        self.assertIn("Privilege escalation denied", err)

        # Invalid: sibling directory outside parent glob
        ok, err = oacp.is_attenuated_subset(
            [{"resource": "fs:///workspace/project-b/secret.txt", "actions": ["fs:read"]}],
            parent_caps,
        )
        self.assertFalse(ok)
        self.assertIn("Privilege escalation denied", err)

    # --- Integration Tests (HTTP + SQLite) ---

    def test_authorize_allow_deny_and_suspend(self):
        base_url = self._start_server()
        root_token = oacp.SESSIONS["jti-root-001"]["token"]

        # ALLOW matching capability
        code, body = self._post_json(base_url, "/v0.1/authorize", {
            "action": "fs:read",
            "resource": "fs:///workspace/project-a/config.yaml",
            "context": {"token": root_token},
        })
        self.assertEqual(code, 200)
        self.assertEqual(body["decision"], "ALLOW")

        # SUSPEND_FOR_APPROVAL capability
        code, body = self._post_json(base_url, "/v0.1/authorize", {
            "action": "net:connect",
            "resource": "net://api.example-vendor.com:443",
            "context": {"token": root_token},
        })
        self.assertEqual(code, 200)
        self.assertEqual(body["decision"], "SUSPEND_FOR_APPROVAL")
        self.assertIn("escalation", body)

        # Fail-closed DENY on missing token
        code, body = self._post_json(base_url, "/v0.1/authorize", {
            "action": "fs:read",
            "resource": "fs:///workspace/project-a/config.yaml",
        })
        self.assertEqual(code, 200)
        self.assertEqual(body["decision"], "DENY")

    def test_cascading_revocation_blocks_delegated_child(self):
        base_url = self._start_server()
        root_token = oacp.SESSIONS["jti-root-001"]["token"]

        # Delegate a child session with narrower read-only scope
        code, child = self._post_json(base_url, "/v0.1/mgmt/sessions/delegate", {
            "parentToken": root_token,
            "capabilities": [
                {
                    "id": "narrow-read",
                    "resource": "fs:///workspace/project-a/docs/**",
                    "actions": ["fs:read"],
                    "onViolation": "DENY",
                }
            ],
        })
        self.assertEqual(code, 200)
        self.assertEqual(child["delegationDepth"], 1)
        child_token = child["token"]

        # Child works before revocation
        code, authz = self._post_json(base_url, "/v0.1/authorize", {
            "action": "fs:read",
            "resource": "fs:///workspace/project-a/docs/readme.md",
            "context": {"token": child_token},
        })
        self.assertEqual(authz["decision"], "ALLOW")

        # Revoke parent
        code, rev = self._post_json(base_url, "/v0.1/mgmt/revoke", {
            "jti": "jti-root-001",
            "reason": "Test kill switch",
        })
        self.assertEqual(code, 200)
        self.assertEqual(rev["status"], "REVOKED")

        # Child is immediately denied because parent is in its prf chain
        code, authz = self._post_json(base_url, "/v0.1/authorize", {
            "action": "fs:read",
            "resource": "fs:///workspace/project-a/docs/readme.md",
            "context": {"token": child_token},
        })
        self.assertEqual(authz["decision"], "DENY")
        self.assertIn("revoked", authz["reason"].lower())

    def test_sqlite_persistence_across_restart(self):
        base_url = self._start_server()

        # Mint a session and revoke it so DB has session + revocation + audit rows
        code, minted = self._post_json(base_url, "/v0.1/mgmt/sessions/mint", {})
        self.assertEqual(code, 200)
        new_jti = minted["jti"]

        code, _ = self._post_json(base_url, "/v0.1/mgmt/revoke", {"jti": new_jti})
        self.assertEqual(code, 200)

        # Simulate server restart by clearing memory and hydrating from SQLite
        oacp.SESSIONS.clear()
        oacp.REVOKED_JTIS.clear()
        oacp.AUDIT_LOG.clear()
        oacp.load_state_from_db()

        self.assertIn(new_jti, oacp.SESSIONS)
        self.assertEqual(oacp.SESSIONS[new_jti]["status"], "REVOKED")
        self.assertIn(new_jti, oacp.REVOKED_JTIS)
        self.assertGreater(len(oacp.AUDIT_LOG), 0)

    def test_mgmt_admin_token_auth_get_and_post(self):
        base_url = self._start_server()
        orig_token = oacp.ADMIN_TOKEN
        oacp.ADMIN_TOKEN = "super-secret-admin-token"
        try:
            # Missing token -> 401 on GET and POST
            code, _ = self._get_json(base_url, "/v0.1/mgmt/sessions")
            self.assertEqual(code, 401)
            code, _ = self._post_json(base_url, "/v0.1/mgmt/sessions/mint", {})
            self.assertEqual(code, 401)

            # Wrong token -> 401 on GET and POST
            bad_headers = {"Authorization": "Bearer wrong-token"}
            code, _ = self._get_json(base_url, "/v0.1/mgmt/sessions", headers=bad_headers)
            self.assertEqual(code, 401)
            code, _ = self._post_json(
                base_url, "/v0.1/mgmt/sessions/mint", {}, headers=bad_headers
            )
            self.assertEqual(code, 401)

            # Valid token -> 200 on GET and POST
            good_headers = {"Authorization": "Bearer super-secret-admin-token"}
            code, _ = self._get_json(base_url, "/v0.1/mgmt/sessions", headers=good_headers)
            self.assertEqual(code, 200)
            code, minted = self._post_json(
                base_url, "/v0.1/mgmt/sessions/mint", {}, headers=good_headers
            )
            self.assertEqual(code, 200)
            self.assertIn("jti", minted)
        finally:
            oacp.ADMIN_TOKEN = orig_token

    def test_request_body_size_limit_returns_413(self):
        base_url = self._start_server()
        orig_limit = oacp.MAX_BODY_BYTES
        oacp.MAX_BODY_BYTES = 128
        try:
            oversized = {"padding": "x" * 256}
            code, body = self._post_json(base_url, "/v0.1/authorize", oversized)
            self.assertEqual(code, 413)
            self.assertIn("exceeds", body["error"])
        finally:
            oacp.MAX_BODY_BYTES = orig_limit

    def test_pdp_audit_jsonl_file_output(self):
        audit_file = Path(self.tmpdir.name) / "pdp_audit.jsonl"
        orig_path = oacp.PDP_AUDIT_LOG_PATH
        oacp.PDP_AUDIT_LOG_PATH = str(audit_file)
        try:
            audit_id = oacp.record_audit(
                "oacp://local/agent/test",
                ["jti-root-001"],
                "fs:read",
                "fs:///workspace/project-a/config.yaml",
                "ALLOW",
                "Unit test audit entry.",
                request_id="req-12345",
            )
            lines = audit_file.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 1)
            entry = json.loads(lines[0])
            self.assertEqual(entry["auditId"], audit_id)
            self.assertEqual(entry["decision"], "ALLOW")
            self.assertEqual(entry["requestId"], "req-12345")
        finally:
            oacp.PDP_AUDIT_LOG_PATH = orig_path

    def test_audit_sink_hook_and_error_isolation(self):
        received = []

        def failing_sink(_entry):
            raise RuntimeError("boom")

        def good_sink(entry):
            received.append(entry)

        orig_sinks = list(oacp.AUDIT_SINKS)
        try:
            oacp.register_audit_sink(failing_sink)
            oacp.register_audit_sink(good_sink)

            oacp.record_audit(
                "oacp://local/agent/test",
                ["jti-root-001"],
                "fs:read",
                "fs:///workspace/project-a/hook-test.txt",
                "ALLOW",
                "Testing audit sink hook.",
                request_id="req-hook-001",
            )
            self.assertEqual(len(received), 1)
            self.assertEqual(received[0]["requestId"], "req-hook-001")
            self.assertEqual(received[0]["decision"], "ALLOW")
        finally:
            oacp.AUDIT_SINKS[:] = orig_sinks

    def test_approval_notifier_hook_and_error_isolation(self):
        base_url = self._start_server()
        notified = []

        def failing_notifier(_approval):
            raise RuntimeError("webhook down")

        def good_notifier(approval):
            notified.append(approval)

        orig_notifiers = list(oacp.APPROVAL_NOTIFIERS)
        try:
            oacp.register_approval_notifier(failing_notifier)
            oacp.register_approval_notifier(good_notifier)

            token = oacp.SESSIONS["jti-root-001"]["token"]
            code, body = self._post_json(
                base_url,
                "/v0.1/authorize",
                {
                    "requestId": "req-hook-apr-001",
                    "actor": {"workloadUri": "oacp://local/agent/data-sync-agent/inst-101"},
                    "action": "net:connect",
                    "resource": "net://api.example-vendor.com:443",
                    "context": {"token": token},
                },
            )
            self.assertEqual(code, 200)
            self.assertEqual(body["decision"], "SUSPEND_FOR_APPROVAL")
            self.assertEqual(len(notified), 1)
            self.assertEqual(notified[0]["requestId"], "req-hook-apr-001")
            self.assertEqual(notified[0]["status"], "PENDING")
        finally:
            oacp.APPROVAL_NOTIFIERS[:] = orig_notifiers


if __name__ == "__main__":
    unittest.main()