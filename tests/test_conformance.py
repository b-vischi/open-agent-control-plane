#!/usr/bin/env python3
"""
Zero-dependency OACP v0.1 Conformance & Smoke Test Suite.

Exercises a live stack:
  - Control Plane:  http://127.0.0.1:8080  (override: OACP_PDP_URL)
  - MCP Proxy:      http://127.0.0.1:8081/mcp (override: OACP_PROXY_URL)
  - Admin token:    optional (override: OACP_ADMIN_TOKEN)

Run:
  python -m unittest discover -s tests -v
"""

import json
import os
import unittest
import urllib.error
import urllib.request

PDP_URL = os.environ.get("OACP_PDP_URL", "http://127.0.0.1:8080").rstrip("/")
PROXY_URL = os.environ.get("OACP_PROXY_URL", "http://127.0.0.1:8081/mcp")
ADMIN_TOKEN = os.environ.get("OACP_ADMIN_TOKEN", "")


def http_json(
    method: str,
    url: str,
    payload: dict | None = None,
    headers: dict | None = None,
) -> tuple[int, dict]:
    req_headers = {"Content-Type": "application/json"}
    if headers:
        req_headers.update(headers)
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8")
        return err.code, json.loads(raw) if raw else {}


def mgmt_headers() -> dict:
    if ADMIN_TOKEN:
        return {"Authorization": f"Bearer {ADMIN_TOKEN}"}
    return {}

@unittest.skipUnless(
    os.environ.get("OACP_RUN_CONFORMANCE") == "1",
    "Skipping live conformance suite (set OACP_RUN_CONFORMANCE=1 with stack running).",
)
class TestOACPConformance(unittest.TestCase):
    def _mint_session(self) -> dict:
        status, body = http_json(
            "POST",
            f"{PDP_URL}/v0.1/mgmt/sessions/mint",
            {},
            headers=mgmt_headers(),
        )
        self.assertEqual(status, 200, f"Expected 200 minting session, got {status}: {body}")
        self.assertIn("token", body)
        self.assertIn("jti", body)
        return body

    def test_01_proxy_missing_token_fails_closed(self):
        status, body = http_json(
            "POST",
            PROXY_URL,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "read_file",
                    "arguments": {"uri": "fs:///workspace/project-a/readme.md"},
                },
            },
        )
        self.assertIn("error", body, f"Expected JSON-RPC error, got {status}: {body}")
        self.assertEqual(body["error"]["code"], -32003)

    def test_02_proxy_tampered_token_denied(self):
        session = self._mint_session()
        bad_token = session["token"][:-4] + "XXXX"
        status, body = http_json(
            "POST",
            PROXY_URL,
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "read_file",
                    "arguments": {"uri": "fs:///workspace/project-a/readme.md"},
                },
            },
            headers={"Authorization": f"Bearer {bad_token}"},
        )
        self.assertIn("error", body, f"Expected JSON-RPC error, got {status}: {body}")
        self.assertEqual(body["error"]["code"], -32003)

    def test_03_proxy_allow_read_file_reaches_mock_upstream(self):
        session = self._mint_session()
        status, body = http_json(
            "POST",
            PROXY_URL,
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "read_file",
                    "arguments": {"uri": "fs:///workspace/project-a/readme.md"},
                },
            },
            headers={
                "Authorization": f"Bearer {session['token']}",
                "X-Request-ID": "req-conf-allow-001",
            },
        )
        self.assertEqual(status, 200, f"Expected 200 ALLOW, got {status}: {body}")
        self.assertIn("result", body, f"Expected upstream result, got: {body}")

    def test_04_proxy_out_of_scope_resource_denied(self):
        session = self._mint_session()
        status, body = http_json(
            "POST",
            PROXY_URL,
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "read_file",
                    "arguments": {"uri": "fs:///etc/passwd"},
                },
            },
            headers={"Authorization": f"Bearer {session['token']}"},
        )
        self.assertIn("error", body, f"Expected DENY for out-of-scope uri, got {status}: {body}")
        self.assertEqual(body["error"]["code"], -32003)

    def test_05_approval_required_then_resolve_session_allow(self):
        session = self._mint_session()
        req_id = "req-conf-apr-001"

        # 1. Trigger SUSPEND_FOR_APPROVAL via /v0.1/authorize on connect_vendor resource
        status, auth_body = http_json(
            "POST",
            f"{PDP_URL}/v0.1/authorize",
            {
                "requestId": req_id,
                "actor": {"workloadUri": session["workloadUri"]},
                "action": "net:connect",
                "resource": "net://api.example-vendor.com:443",
                "context": {"token": session["token"]},
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(auth_body.get("decision"), "SUSPEND_FOR_APPROVAL")
        self.assertEqual(auth_body.get("requestId"), req_id)
        approval_id = auth_body["escalation"]["approvalId"]

        # 2. Resolve with session-scoped ALLOW
        status, res_body = http_json(
            "POST",
            f"{PDP_URL}/v0.1/mgmt/approvals/{approval_id}/resolve",
            {"decision": "ALLOW", "scope": "session", "comment": "Approved by conformance test"},
            headers=mgmt_headers(),
        )
        self.assertEqual(status, 200)
        self.assertEqual(res_body.get("decision"), "ALLOW")

        # 3. Retry same request -> should now ALLOW
        status, retry_body = http_json(
            "POST",
            f"{PDP_URL}/v0.1/authorize",
            {
                "requestId": f"{req_id}-retry",
                "actor": {"workloadUri": session["workloadUri"]},
                "action": "net:connect",
                "resource": "net://api.example-vendor.com:443",
                "context": {"token": session["token"]},
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(retry_body.get("decision"), "ALLOW")

    def test_06_cascading_revocation_blocks_delegated_child(self):
        parent = self._mint_session()

        # Delegate a narrowed child session
        status, child = http_json(
            "POST",
            f"{PDP_URL}/v0.1/mgmt/sessions/delegate",
            {
                "parentToken": parent["token"],
                "capabilities": [
                    {
                        "id": "narrow-read",
                        "resource": "fs:///workspace/project-a/sub/**",
                        "actions": ["fs:read"],
                        "onViolation": "DENY",
                    }
                ],
            },
            headers=mgmt_headers(),
        )
        self.assertEqual(status, 200, f"Delegation failed: {child}")

        # Revoke parent
        status, rev = http_json(
            "POST",
            f"{PDP_URL}/v0.1/mgmt/revoke",
            {"jti": parent["jti"], "reason": "Conformance test kill switch"},
            headers=mgmt_headers(),
        )
        self.assertEqual(status, 200)
        self.assertEqual(rev.get("status"), "REVOKED")

        # Child token must now be denied due to revoked parent in prf chain
        status, auth_body = http_json(
            "POST",
            f"{PDP_URL}/v0.1/authorize",
            {
                "actor": {"workloadUri": child["workloadUri"]},
                "action": "fs:read",
                "resource": "fs:///workspace/project-a/sub/file.txt",
                "context": {"token": child["token"]},
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(auth_body.get("decision"), "DENY")

    def test_07_delegation_privilege_escalation_denied(self):
        parent = self._mint_session()
        status, body = http_json(
            "POST",
            f"{PDP_URL}/v0.1/mgmt/sessions/delegate",
            {
                "parentToken": parent["token"],
                "capabilities": [
                    {
                        "id": "escalate-write",
                        "resource": "fs:///workspace/project-a/**",
                        "actions": ["fs:write"],
                        "onViolation": "DENY",
                    }
                ],
            },
            headers=mgmt_headers(),
        )
        self.assertEqual(status, 403, f"Expected 403 privilege escalation block, got {status}: {body}")


if __name__ == "__main__":
    unittest.main()