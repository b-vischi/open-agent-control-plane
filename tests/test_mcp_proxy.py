#!/usr/bin/env python3
"""
Regression tests for examples/mcp_proxy.py (Zero-Dependency).

Covers the four core tollbooth invariants:
  1. ALLOW forwards the JSON-RPC request upstream and returns its response.
  2. DENY blocks at the proxy (-32003); upstream is never called.
  3. SUSPEND_FOR_APPROVAL blocks at the proxy (-32001) with approvalId; upstream is never called.
  4. Fail-closed: if the Control Plane is unreachable, proxy returns DENY (-32003); upstream is never called.
"""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from unittest.mock import MagicMock, patch

# Ensure repo root is on sys.path so `examples.mcp_proxy` can be imported cleanly.
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from examples import mcp_proxy  # noqa: E402


class _MockControlPlaneHandler(BaseHTTPRequestHandler):
    """Stub /v0.1/authorize returning deterministic decisions by action."""

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        payload = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
        action = payload.get("action")

        if action == "fs:read":
            resp = {"decision": "ALLOW", "reason": "Matched workspace-read capability."}
        elif action == "net:connect":
            resp = {
                "decision": "SUSPEND_FOR_APPROVAL",
                "reason": "Policy requires human approval (apr-test-01).",
                "escalation": {
                    "approvalId": "apr-test-01",
                    "timeoutSeconds": 300,
                    "timeoutAction": "DENY",
                },
            }
        else:
            resp = {"decision": "DENY", "reason": "No matching capability."}

        body = json.dumps(resp).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass  # Keep test output clean


class _MockUpstreamHandler(BaseHTTPRequestHandler):
    """Stub upstream MCP server that counts how many requests actually got through."""

    hits = 0

    def do_POST(self):
        type(self).hits += 1
        length = int(self.headers.get("Content-Length", 0))
        rpc = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
        resp = {
            "jsonrpc": "2.0",
            "id": rpc.get("id", 1),
            "result": {"content": [{"type": "text", "text": "upstream-ok"}]},
        }
        body = json.dumps(resp).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass


def _start_server(handler_cls):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port


class TestMCPProxy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cp_server, cls.cp_port = _start_server(_MockControlPlaneHandler)
        cls.up_server, cls.up_port = _start_server(_MockUpstreamHandler)
        cls.proxy_server, cls.proxy_port = _start_server(mcp_proxy.MCPProxyHandler)

        # Save original module URLs so we can restore them cleanly in tearDownClass.
        cls._orig_cp_url = mcp_proxy.CONTROL_PLANE_URL
        cls._orig_up_url = mcp_proxy.UPSTREAM_MCP_URL

        mcp_proxy.CONTROL_PLANE_URL = f"http://127.0.0.1:{cls.cp_port}/v0.1/authorize"
        mcp_proxy.UPSTREAM_MCP_URL = f"http://127.0.0.1:{cls.up_port}/mcp"

    @classmethod
    def tearDownClass(cls):
        mcp_proxy.CONTROL_PLANE_URL = cls._orig_cp_url
        mcp_proxy.UPSTREAM_MCP_URL = cls._orig_up_url
        for server in (cls.proxy_server, cls.up_server, cls.cp_server):
            server.shutdown()
            server.server_close()

    def setUp(self):
        _MockUpstreamHandler.hits = 0
        mcp_proxy.CONTROL_PLANE_URL = f"http://127.0.0.1:{self.cp_port}/v0.1/authorize"

    def _post_proxy(self, rpc_payload: dict, token: str | None = "tok-test") -> tuple[int, dict]:
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.proxy_port}/mcp",
            data=json.dumps(rpc_payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    def test_allow_forwards_upstream(self):
        status, body = self._post_proxy({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"uri": "fs:///workspace/project-a/config.yaml"}},
        })
        self.assertEqual(status, 200)
        self.assertEqual(body["result"]["content"][0]["text"], "upstream-ok")
        self.assertEqual(_MockUpstreamHandler.hits, 1)

    def test_deny_blocks_without_hitting_upstream(self):
        status, body = self._post_proxy({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "delete_database", "arguments": {}},
        })
        self.assertEqual(status, 403)
        self.assertEqual(body["error"]["code"], -32003)
        self.assertIn("DENY:", body["error"]["message"])
        self.assertEqual(_MockUpstreamHandler.hits, 0)

    def test_suspend_for_approval_blocks_with_escalation_data(self):
        status, body = self._post_proxy({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "connect_vendor", "arguments": {"url": "net://api.example-vendor.com:443"}},
        })
        self.assertEqual(status, 403)
        self.assertEqual(body["error"]["code"], -32001)
        self.assertEqual(body["error"]["data"]["approvalId"], "apr-test-01")
        self.assertEqual(_MockUpstreamHandler.hits, 0)

    def test_fail_closed_when_control_plane_unreachable(self):
        # Point the proxy at a closed localhost port to simulate Control Plane outage.
        mcp_proxy.CONTROL_PLANE_URL = "http://127.0.0.1:1/v0.1/authorize"
        status, body = self._post_proxy({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"uri": "fs:///workspace/project-a/config.yaml"}},
        })
        self.assertEqual(status, 403)
        self.assertEqual(body["error"]["code"], -32003)
        self.assertIn("fail-closed", body["error"]["message"])
        self.assertEqual(_MockUpstreamHandler.hits, 0)

class TestAuditLogging(unittest.TestCase):
    def test_write_audit_event_to_file(self):
        with tempfile.NamedTemporaryFile(mode="r+", delete=False, suffix=".jsonl") as tmp:
            tmp_path = tmp.name

        try:
            with patch.object(mcp_proxy, "AUDIT_LOG_PATH", tmp_path):
                mcp_proxy.write_audit_event(
                    request_id=42,
                    action="tools/call",
                    resource="db/read",
                    decision="ALLOW",
                    reason="Policy matched",
                    latency_ms=12.3456,
                )

            with open(tmp_path, "r", encoding="utf-8") as f:
                lines = f.readlines()

            self.assertEqual(len(lines), 1)
            record = json.loads(lines[0])
            self.assertEqual(record["request_id"], 42)
            self.assertEqual(record["action"], "tools/call")
            self.assertEqual(record["resource"], "db/read")
            self.assertEqual(record["decision"], "ALLOW")
            self.assertEqual(record["reason"], "Policy matched")
            self.assertEqual(record["latency_ms"], 12.35)
            self.assertIn("timestamp", record)
        finally:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)

    def test_write_audit_event_to_stdout(self):
        buf = io.StringIO()
        with patch.object(mcp_proxy, "AUDIT_LOG_PATH", "-"), patch("sys.stdout", buf):
            mcp_proxy.write_audit_event(
                request_id=99,
                action="tools/call",
                resource="admin/delete",
                decision="DENY",
                reason="Forbidden",
            )

        record = json.loads(buf.getvalue())
        self.assertEqual(record["request_id"], 99)
        self.assertEqual(record["decision"], "DENY")
        self.assertNotIn("latency_ms", record)


class TestUpstreamCredentialInjection(unittest.TestCase):
    def _mock_urlopen_response(self, payload: dict, status: int = 200):
        mock_resp = MagicMock()
        mock_resp.status = status
        mock_resp.read.return_value = json.dumps(payload).encode("utf-8")
        mock_resp.__enter__.return_value = mock_resp
        return mock_resp

    @patch("examples.mcp_proxy.urllib.request.urlopen")
    def test_no_api_key_omits_auth_header(self, mock_urlopen):
        mock_urlopen.return_value = self._mock_urlopen_response({"ok": True})
        with patch.object(mcp_proxy, "UPSTREAM_API_KEY", ""), patch.object(
            mcp_proxy, "UPSTREAM_AUTH_HEADER", "Authorization"
        ):
            status, data = mcp_proxy.forward_to_upstream(b'{"jsonrpc":"2.0"}')

        self.assertEqual(status, 200)
        self.assertEqual(data, {"ok": True})
        req = mock_urlopen.call_args[0][0]
        self.assertEqual(req.get_header("Content-type"), "application/json")
        self.assertIsNone(req.get_header("Authorization"))

    @patch("examples.mcp_proxy.urllib.request.urlopen")
    def test_authorization_header_adds_bearer_prefix(self, mock_urlopen):
        mock_urlopen.return_value = self._mock_urlopen_response({"ok": True})
        with patch.object(mcp_proxy, "UPSTREAM_API_KEY", "secret-123"), patch.object(
            mcp_proxy, "UPSTREAM_AUTH_HEADER", "Authorization"
        ):
            mcp_proxy.forward_to_upstream(b'{"jsonrpc":"2.0"}')

        req = mock_urlopen.call_args[0][0]
        self.assertEqual(req.get_header("Authorization"), "Bearer secret-123")

    @patch("examples.mcp_proxy.urllib.request.urlopen")
    def test_authorization_header_does_not_double_bearer(self, mock_urlopen):
        mock_urlopen.return_value = self._mock_urlopen_response({"ok": True})
        with patch.object(
            mcp_proxy, "UPSTREAM_API_KEY", "Bearer already-prefixed"
        ), patch.object(mcp_proxy, "UPSTREAM_AUTH_HEADER", "Authorization"):
            mcp_proxy.forward_to_upstream(b'{"jsonrpc":"2.0"}')

        req = mock_urlopen.call_args[0][0]
        self.assertEqual(req.get_header("Authorization"), "Bearer already-prefixed")

    @patch("examples.mcp_proxy.urllib.request.urlopen")
    def test_custom_api_key_header(self, mock_urlopen):
        mock_urlopen.return_value = self._mock_urlopen_response({"ok": True})
        with patch.object(mcp_proxy, "UPSTREAM_API_KEY", "raw-key-xyz"), patch.object(
            mcp_proxy, "UPSTREAM_AUTH_HEADER", "X-API-Key"
        ):
            mcp_proxy.forward_to_upstream(b'{"jsonrpc":"2.0"}')

        req = mock_urlopen.call_args[0][0]
        self.assertEqual(req.get_header("X-api-key"), "raw-key-xyz")
        self.assertIsNone(req.get_header("Authorization"))


if __name__ == "__main__":
    unittest.main()