#!/usr/bin/env python3
"""
OACP v0.1 MCP Proxy Adapter ("The Tollbooth" - Zero-Dependency)

Sits between an MCP client/agent and an upstream MCP server:
  Client -> POST http://127.0.0.1:8081/mcp (Authorization: Bearer <oacp-token>)
         -> POST http://127.0.0.1:8080/v0.1/authorize (OACP Control Plane)
         -> ALLOW: forwards request to http://127.0.0.1:8082/mcp
         -> DENY / SUSPEND_FOR_APPROVAL: blocks request immediately (upstream never called)
"""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import json
import urllib.error
import urllib.request
import uuid
import os
import datetime
import time

PROXY_HOST = os.environ.get("OACP_HOST", "127.0.0.1")
PROXY_PORT = 8081

CONTROL_PLANE_URL = os.environ.get(
    "CONTROL_PLANE_URL", "http://127.0.0.1:8080/v0.1/authorize"
)
UPSTREAM_MCP_URL = os.environ.get(
    "UPSTREAM_MCP_URL", "http://127.0.0.1:8082/mcp"
)

POLICY_MAP_PATH = os.environ.get(
    "OACP_MCP_POLICY_MAP",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "mcp_policy_map.json"),
)

AUDIT_LOG_PATH = os.environ.get("OACP_AUDIT_LOG", "audit.jsonl")

UPSTREAM_AUTH_HEADER = os.environ.get("UPSTREAM_AUTH_HEADER", "Authorization")
UPSTREAM_API_KEY = os.environ.get("UPSTREAM_API_KEY", "")

def write_audit_event(
    request_id,
    action: str,
    resource: str,
    decision: str,
    reason: str = "",
    latency_ms: float | None = None,
) -> None:
    record = {
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "request_id": request_id,
        "action": action,
        "resource": resource,
        "decision": decision,
        "reason": reason,
    }
    if latency_ms is not None:
        record["latency_ms"] = round(latency_ms, 2)

    line = json.dumps(record) + "\n"
    if AUDIT_LOG_PATH == "-":
        print(line, end="", flush=True)
    else:
        with open(AUDIT_LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line)


def load_policy_map(path: str | None = None) -> dict:
    """Load MCP-to-OACP tool mappings from a JSON manifest file."""
    if path is None:
        env_path = os.environ.get("OACP_POLICY_MAP_PATH")
        if env_path:
            path = env_path
        else:
            candidate = Path(POLICY_MAP_PATH)
            if not candidate.exists():
                candidate = Path("/app/examples/mcp_policy_map.json")
            path = str(candidate)
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    return data.get("tools", {})


TOOL_POLICY_MAP = load_policy_map()


def map_mcp_to_oacp(rpc: dict) -> tuple[str, str]:
    """Extract (action, resource) from a JSON-RPC 2.0 MCP request."""
    method = rpc.get("method", "unknown")
    params = rpc.get("params", {}) or {}

    if method == "resources/read":
        return "fs:read", params.get("uri", "fs:///unknown")

    if method == "tools/call":
        tool_name = params.get("name", "unknown")
        args = params.get("arguments", {}) or {}
        rule = TOOL_POLICY_MAP.get(tool_name)
        if rule:
            action = rule["action"]
            res_arg = rule.get("resource_arg")
            default_res = rule.get("default_resource", f"mcp://upstream/{tool_name}")
            resource = args.get(res_arg, default_res) if res_arg else default_res
            return action, resource
        return "mcp:tool_call", f"mcp://upstream/{tool_name}"

    return f"mcp:{method}", "mcp://upstream"


def authorize_with_control_plane(action: str, resource: str, token: str | None) -> dict:
    """Ask the OACP Control Plane for a decision. Fails closed (DENY) on any error."""
    request_id = f"req-mcp-{uuid.uuid4().hex[:8]}"
    payload = {
        "requestId": request_id,
        "action": action,
        "resource": resource,
        "context": {"token": token} if token else {},
    }
    req = urllib.request.Request(
        CONTROL_PLANE_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "X-Request-ID": request_id,
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            result = json.loads(resp.read().decode("utf-8"))
            result.setdefault("requestId", request_id)
            return result
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        # Fail-closed: if the Control Plane is unreachable, DENY the action.
        return {
            "requestId": request_id,
            "decision": "DENY",
            "reason": f"Control Plane unreachable (fail-closed): {exc}",
        }


def forward_to_upstream(rpc_body: bytes) -> tuple[int, dict]:
    """Forward an approved JSON-RPC request to the upstream MCP server."""
    headers = {"Content-Type": "application/json"}
    if UPSTREAM_API_KEY:
        if UPSTREAM_AUTH_HEADER.lower() == "authorization" and not UPSTREAM_API_KEY.lower().startswith("bearer "):
            headers[UPSTREAM_AUTH_HEADER] = f"Bearer {UPSTREAM_API_KEY}"
        else:
            headers[UPSTREAM_AUTH_HEADER] = UPSTREAM_API_KEY

    req = urllib.request.Request(
        UPSTREAM_MCP_URL,
        data=rpc_body,
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError) as exc:
        return 502, {"error": f"Upstream MCP server unreachable: {exc}"}


class MCPProxyHandler(BaseHTTPRequestHandler):
    def _send_json(self, status_code: int, payload: dict):
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _extract_bearer_token(self) -> str | None:
        auth = self.headers.get("Authorization", "")
        if auth.lower().startswith("bearer "):
            return auth[7:].strip() or None
        return None

    def do_POST(self):
        path = self.path.split("?")[0]
        if path != "/mcp":
            self._send_json(404, {"error": "Not found"})
            return

        length = int(self.headers.get("Content-Length", 0))
        raw_body = self.rfile.read(length) if length else b"{}"
        try:
            rpc = json.loads(raw_body.decode("utf-8"))
        except json.JSONDecodeError:
            self._send_json(400, {"error": "Invalid JSON body"})
            return

        rpc_id = rpc.get("id", 1)
        token = self._extract_bearer_token()
        action, resource = map_mcp_to_oacp(rpc)

        start_time = time.perf_counter()
        authz = authorize_with_control_plane(action, resource, token)
        latency_ms = (time.perf_counter() - start_time) * 1000

        decision = authz.get("decision", "DENY")
        reason = authz.get("reason", "No reason provided.")

        write_audit_event(
            request_id=rpc_id,
            action=action,
            resource=resource,
            decision=decision,
            reason=reason,
            latency_ms=latency_ms,
        )
        print(f"[MCP PROXY] {action} on {resource} -> {decision} ({reason})")

        if decision == "ALLOW":
            status, upstream_resp = forward_to_upstream(raw_body)
            self._send_json(status, upstream_resp)
            return

        if decision == "SUSPEND_FOR_APPROVAL":
            self._send_json(403, {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "error": {
                    "code": -32001,
                    "message": f"SUSPEND_FOR_APPROVAL: {reason}",
                    "data": authz.get("escalation", {}),
                },
            })
            return

        # Default DENY
        self._send_json(403, {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "error": {
                "code": -32003,
                "message": f"DENY: {reason}",
            },
        })

    def log_message(self, fmt, *args):
        print(f"[MCP PROXY] {self.address_string()} - {fmt % args}")


def main():
    server = ThreadingHTTPServer((PROXY_HOST, PROXY_PORT), MCPProxyHandler)
    print(f"OACP MCP Proxy running on http://{PROXY_HOST}:{PROXY_PORT}/mcp")
    print(f"  -> Control Plane: {CONTROL_PLANE_URL}")
    print(f"  -> Upstream MCP:  {UPSTREAM_MCP_URL}")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")
        server.server_close()


if __name__ == "__main__":
    main()