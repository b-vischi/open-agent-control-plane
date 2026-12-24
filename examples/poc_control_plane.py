#!/usr/bin/env python3
"""
OACP v0.1 Proof-of-Concept Control Plane (In-Memory Mock Server)

Implements:
  - Data Plane Protocol (spec/04): POST /v0.1/authorize
  - Management API (spec/05):
      GET  /v0.1/mgmt/approvals
      POST /v0.1/mgmt/approvals/{approvalId}/resolve
      GET  /v0.1/mgmt/sessions
      POST /v0.1/mgmt/revoke
      GET  /v0.1/mgmt/audit
      POST /v0.1/mgmt/manifests/validate

Run:
  python3 examples/poc_control_plane.py
"""

from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re
import uuid

from pathlib import Path

SCHEMA_PATH = Path(__file__).resolve().parent.parent / "schemas" / "manifest-v0.1.schema.json"
try:
    import jsonschema  # Optional: full JSON Schema Draft 2020-12 validation
except ImportError:
    jsonschema = None

MANIFEST_SCHEMA = json.loads(SCHEMA_PATH.read_text(encoding="utf-8")) if SCHEMA_PATH.exists() else None

HOST = "127.0.0.1"
PORT = 8080

# ---------------------------------------------------------------------------
# In-Memory State (Reset on Restart)
# ---------------------------------------------------------------------------
REVOKED_JTIS = set()
SESSION_APPROVALS = set()  # (jti, action, resource)

now = datetime.now(timezone.utc)
SESSIONS = {
    "jti-root-001": {
        "jti": "jti-root-001",
        "workloadUri": "oacp://local/agent/data-sync-agent/inst-101",
        "manifestName": "vendor-to-portal-sync",
        "delegationDepth": 0,
        "issuedAt": now.isoformat(),
        "expiresAt": (now + timedelta(minutes=15)).isoformat(),
        "status": "ACTIVE",
        "capabilities": [
            {
                "id": "workspace-read",
                "resource": "fs:///workspace/project-a/**",
                "actions": ["fs:read"],
                "onViolation": "DENY",
            },
            {
                "id": "vendor-api-write",
                "resource": "net://api.example-vendor.com:443",
                "actions": ["net:connect"],
                "onViolation": "SUSPEND_FOR_APPROVAL",
            },
        ],
    }
}

APPROVALS = {}
AUDIT_LOG = [
    {
        "auditId": "aud-init-001",
        "timestamp": now.isoformat(),
        "actor": "oacp://local/agent/data-sync-agent/inst-101",
        "chain": ["jti-root-001"],
        "action": "fs:read",
        "resource": "fs:///workspace/project-a/config.yaml",
        "decision": "ALLOW",
        "reason": "Matched capability 'workspace-read'.",
    }
]


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def resource_matches(pattern: str, target: str) -> bool:
    if pattern.endswith("/**"):
        return target.startswith(pattern[:-3])
    return pattern == target


def record_audit(actor: str, chain: list, action: str, resource: str, decision: str, reason: str) -> str:
    audit_id = f"aud-{uuid.uuid4().hex[:6]}"
    AUDIT_LOG.insert(
        0,
        {
            "auditId": audit_id,
            "timestamp": utc_now_iso(),
            "actor": actor,
            "chain": chain,
            "action": action,
            "resource": resource,
            "decision": decision,
            "reason": reason,
        },
    )
    return audit_id

def validate_manifest_against_schema(manifest: dict) -> list[str]:
    """Validate a manifest against schemas/manifest-v0.1.schema.json."""
    if not MANIFEST_SCHEMA:
        return ["Schema file not found at schemas/manifest-v0.1.schema.json"]

    # Path A: Full validation if `jsonschema` is installed
    if jsonschema is not None:
        validator_cls = jsonschema.validators.validator_for(MANIFEST_SCHEMA)
        validator = validator_cls(MANIFEST_SCHEMA)
        return [
            f"{'/'.join(str(p) for p in err.path) or 'root'}: {err.message}"
            for err in sorted(validator.iter_errors(manifest), key=lambda e: list(e.path))
        ]

    # Path B: Zero-dependency schema-driven checks (reads directly from the JSON schema)
    errors = []
    for key in MANIFEST_SCHEMA.get("required", []):
        if key not in manifest:
            errors.append(f"Missing required field: '{key}'")

    props = MANIFEST_SCHEMA.get("properties", {})
    for field, rule in props.items():
        if field not in manifest:
            continue
        val = manifest[field]
        if "const" in rule and val != rule["const"]:
            errors.append(f"'{field}' must be '{rule['const']}' (got '{val}')")
        if "enum" in rule and val not in rule["enum"]:
            errors.append(f"'{field}' must be one of {rule['enum']} (got '{val}')")

    # Enforce explicit no-environment-inheritance rule
    env = manifest.get("environment")
    if isinstance(env, dict) and env.get("inheritHostEnv") is not False:
        errors.append("environment.inheritHostEnv MUST be false.")

    return errors


# ---------------------------------------------------------------------------
# HTTP Request Handler
# ---------------------------------------------------------------------------
class OACPHandler(BaseHTTPRequestHandler):
    def _send_json(self, status_code: int, payload: dict):
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        # Enable CORS so an optional local HTML/JS console can connect
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length", 0))
        if length == 0:
            return {}
        return json.loads(self.rfile.read(length).decode("utf-8"))

    def do_OPTIONS(self):
        self._send_json(204, {})

    def do_GET(self):
        path = self.path.split("?")[0]

        if path == "/v0.1/mgmt/approvals":
            pending = [a for a in APPROVALS.values() if a["status"] == "PENDING"]
            self._send_json(200, {"approvals": pending})
            return

        if path == "/v0.1/mgmt/sessions":
            self._send_json(200, {"sessions": list(SESSIONS.values())})
            return

        if path == "/v0.1/mgmt/audit":
            self._send_json(200, {"events": AUDIT_LOG[:100]})
            return

        self._send_json(404, {"error": "Not found"})

    def do_POST(self):
        path = self.path.split("?")[0]
        try:
            body = self._read_json()
        except json.JSONDecodeError:
            self._send_json(400, {"error": "Invalid JSON body"})
            return

        # ------------------------------------------------------------------
        # 1. Data Plane Authorization Check (spec/04)
        # ------------------------------------------------------------------
        if path == "/v0.1/authorize":
            req_id = body.get("requestId", f"req-{uuid.uuid4().hex[:8]}")
            actor = body.get("actor", {})
            workload_uri = actor.get("workloadUri", "oacp://unknown")
            jti = body.get("context", {}).get("jti", "jti-root-001")
            chain = body.get("context", {}).get("parentChain", [jti])
            action = body.get("action", "")
            resource = body.get("resource", "")

            # Check active revocation list first (fail-closed)
            if jti in REVOKED_JTIS or any(parent in REVOKED_JTIS for parent in chain):
                reason = "Token or parent token has been revoked."
                aud = record_audit(workload_uri, chain, action, resource, "DENY", reason)
                self._send_json(
                    200,
                    {"requestId": req_id, "decision": "DENY", "reason": reason, "auditId": aud},
                )
                return

            session = SESSIONS.get(jti)
            if not session:
                reason = "Unknown session token; defaultAction is DENY."
                aud = record_audit(workload_uri, chain, action, resource, "DENY", reason)
                self._send_json(
                    200,
                    {"requestId": req_id, "decision": "DENY", "reason": reason, "auditId": aud},
                )
                return

            # Check if Principal already granted session-scoped approval
            if (jti, action, resource) in SESSION_APPROVALS:
                reason = "Allowed by prior session-scoped Principal approval."
                aud = record_audit(workload_uri, chain, action, resource, "ALLOW", reason)
                self._send_json(
                    200,
                    {"requestId": req_id, "decision": "ALLOW", "reason": reason, "auditId": aud},
                )
                return

            # Evaluate capabilities
            for cap in session["capabilities"]:
                if resource_matches(cap["resource"], resource) and action in cap["actions"]:
                    if cap["onViolation"] == "SUSPEND_FOR_APPROVAL":
                        approval_id = f"apr-{uuid.uuid4().hex[:4]}"
                        expires_at = (datetime.now(timezone.utc) + timedelta(seconds=300)).isoformat()
                        APPROVALS[approval_id] = {
                            "approvalId": approval_id,
                            "requestId": req_id,
                            "jti": jti,
                            "workloadUri": workload_uri,
                            "action": action,
                            "resource": resource,
                            "reason": f"Capability '{cap['id']}' requires human approval.",
                            "expiresAt": expires_at,
                            "timeoutAction": "DENY",
                            "status": "PENDING",
                        }
                        aud = record_audit(
                            workload_uri,
                            chain,
                            action,
                            resource,
                            "SUSPEND_FOR_APPROVAL",
                            f"Escalated as {approval_id}.",
                        )
                        self._send_json(
                            200,
                            {
                                "requestId": req_id,
                                "decision": "SUSPEND_FOR_APPROVAL",
                                "reason": f"Policy requires human approval ({approval_id}).",
                                "policyId": cap["id"],
                                "escalation": {
                                    "approvalId": approval_id,
                                    "timeoutSeconds": 300,
                                    "timeoutAction": "DENY",
                                },
                                "auditId": aud,
                            },
                        )
                        return

                    reason = f"Matched capability '{cap['id']}'."
                    aud = record_audit(workload_uri, chain, action, resource, "ALLOW", reason)
                    self._send_json(
                        200,
                        {
                            "requestId": req_id,
                            "decision": "ALLOW",
                            "reason": reason,
                            "policyId": cap["id"],
                            "auditId": aud,
                        },
                    )
                    return

            # Default fail-closed DENY
            reason = "No matching capability; defaultAction is DENY."
            aud = record_audit(workload_uri, chain, action, resource, "DENY", reason)
            self._send_json(
                200,
                {"requestId": req_id, "decision": "DENY", "reason": reason, "auditId": aud},
            )
            return

        # ------------------------------------------------------------------
        # 2. Management API: Resolve HITL Approval (spec/05)
        # ------------------------------------------------------------------
        match = re.match(r"^/v0\.1/mgmt/approvals/([^/]+)/resolve$", path)
        if match:
            approval_id = match.group(1)
            approval = APPROVALS.get(approval_id)
            if not approval:
                self._send_json(404, {"error": f"Approval {approval_id} not found"})
                return

            decision = body.get("decision", "DENY")
            scope = body.get("scope", "once")
            comment = body.get("comment", "")

            approval["status"] = f"RESOLVED_{decision}"
            if decision == "ALLOW" and scope == "session":
                SESSION_APPROVALS.add((approval["jti"], approval["action"], approval["resource"]))

            record_audit(
                "principal://local/human-operator",
                [approval["jti"]],
                approval["action"],
                approval["resource"],
                decision,
                f"Resolved {approval_id} (scope={scope}). {comment}".strip(),
            )
            self._send_json(
                200,
                {
                    "approvalId": approval_id,
                    "decision": decision,
                    "scope": scope,
                    "resolvedAt": utc_now_iso(),
                },
            )
            return

        # ------------------------------------------------------------------
        # 3. Management API: Cascading Revocation / Kill Switch (spec/05)
        # ------------------------------------------------------------------
        if path == "/v0.1/mgmt/revoke":
            jti = body.get("jti")
            reason = body.get("reason", "Revoked by Principal.")
            if not jti or jti not in SESSIONS:
                self._send_json(404, {"error": f"Session {jti} not found"})
                return

            REVOKED_JTIS.add(jti)
            SESSIONS[jti]["status"] = "REVOKED"
            record_audit(
                "principal://local/human-operator",
                [jti],
                "session:revoke",
                f"oacp://token/{jti}",
                "DENY",
                reason,
            )
            self._send_json(200, {"jti": jti, "status": "REVOKED", "timestamp": utc_now_iso()})
            return

        # ------------------------------------------------------------------
        # 3b. Management API: Mint New Session (Demo Helper)
        # ------------------------------------------------------------------
        if path == "/v0.1/mgmt/sessions/mint":
            new_index = len(SESSIONS) + 1
            new_jti = f"jti-root-{new_index:03d}"
            issued = datetime.now(timezone.utc)
            SESSIONS[new_jti] = {
                "jti": new_jti,
                "workloadUri": f"oacp://local/agent/data-sync-agent/inst-{100 + new_index}",
                "manifestName": "vendor-to-portal-sync",
                "delegationDepth": 0,
                "issuedAt": issued.isoformat(),
                "expiresAt": (issued + timedelta(minutes=15)).isoformat(),
                "status": "ACTIVE",
                "capabilities": SESSIONS["jti-root-001"]["capabilities"],
            }
            record_audit(
                "principal://local/human-operator",
                [new_jti],
                "session:mint",
                f"oacp://token/{new_jti}",
                "ALLOW",
                "Minted new workload session.",
            )
            self._send_json(200, SESSIONS[new_jti])
            return

        # ------------------------------------------------------------------
        # 4. Management API: Schema-Backed Manifest Validation (spec/05)
        # ------------------------------------------------------------------
        if path == "/v0.1/mgmt/manifests/validate":
            errors = validate_manifest_against_schema(body)
            self._send_json(
                200,
                {
                    "valid": len(errors) == 0,
                    "validator": "jsonschema" if jsonschema else "stdlib-schema",
                    "schema": SCHEMA_PATH.name,
                    "errors": errors,
                },
            )
            return

        self._send_json(404, {"error": "Not found"})

    def log_message(self, fmt, *args):
        print(f"[OACP] {self.address_string()} - {fmt % args}")


if __name__ == "__main__":
    server = ThreadingHTTPServer((HOST, PORT), OACPHandler)
    print(f"OACP v0.1 POC Control Plane running on http://{HOST}:{PORT}")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")
        server.server_close()