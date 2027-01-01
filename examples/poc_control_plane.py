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
import sqlite3
import os
from pathlib import Path
from typing import Callable
import base64
import hashlib
import hmac
import secrets

SCHEMA_CANDIDATES = (
    Path("/app/schemas/manifest-v0.1.schema.json"),
    Path(__file__).resolve().parent.parent / "schemas" / "manifest-v0.1.schema.json",
    Path(__file__).resolve().parent / "schemas" / "manifest-v0.1.schema.json",
    Path("schemas/manifest-v0.1.schema.json"),
)
SCHEMA_PATH = SCHEMA_CANDIDATES[0]

try:
    import jsonschema  # Optional: full JSON Schema Draft 2020-12 validation
except ImportError:
    jsonschema = None


def _load_manifest_schema() -> dict | None:
    env_path = os.environ.get("OACP_MANIFEST_SCHEMA")
    paths = [Path(env_path), *SCHEMA_CANDIDATES] if env_path else list(SCHEMA_CANDIDATES)
    for candidate in paths:
        try:
            if candidate.is_file():
                return json.loads(candidate.read_text(encoding="utf-8"))
        except OSError:
            continue
    return None


MANIFEST_SCHEMA = _load_manifest_schema()

HOST = os.environ.get("OACP_HOST", "127.0.0.1")
PORT = 8080

ADMIN_TOKEN = os.environ.get("OACP_ADMIN_TOKEN", "")

DATA_DIR = Path(os.environ.get("OACP_DATA_DIR", Path(__file__).resolve().parent))
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = DATA_DIR / "oacp_state.db"
KEY_PATH = DATA_DIR / ".oacp_key"

MAX_BODY_BYTES = int(os.environ.get("OACP_MAX_BODY_BYTES", str(64 * 1024)))  # 64 KB default

PDP_AUDIT_LOG_PATH = os.environ.get("OACP_PDP_AUDIT_LOG", "")


def load_or_create_signing_key() -> bytes:
    """Load HMAC signing key from OACP_SIGNING_KEY env var, local key file, or generate once."""
    env_key = os.environ.get("OACP_SIGNING_KEY", "").strip()
    if env_key:
        try:
            return bytes.fromhex(env_key)
        except ValueError:
            return env_key.encode("utf-8")

    if KEY_PATH.exists():
        return bytes.fromhex(KEY_PATH.read_text(encoding="utf-8").strip())

    new_key = secrets.token_bytes(32)
    KEY_PATH.write_text(new_key.hex(), encoding="utf-8")
    return new_key


SIGNING_KEY = load_or_create_signing_key()

# ---------------------------------------------------------------------------
# In-Memory State (Reset on Restart)
# ---------------------------------------------------------------------------
REVOKED_JTIS = set()
SESSION_APPROVALS = set()  # (jti, action, resource)


def init_db() -> None:
    """Create SQLite tables if they don't exist yet."""
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS sessions (
                jti TEXT PRIMARY KEY,
                data TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS revoked_jtis (
                jti TEXT PRIMARY KEY,
                revoked_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                entry TEXT NOT NULL
            )
            """
        )
        conn.commit()


def db_save_session(jti: str, session_data: dict) -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "INSERT OR REPLACE INTO sessions (jti, data) VALUES (?, ?)",
            (jti, json.dumps(session_data)),
        )
        conn.commit()


def db_add_revoked(jti: str) -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "INSERT OR IGNORE INTO revoked_jtis (jti, revoked_at) VALUES (?, ?)",
            (jti, datetime.now(timezone.utc).isoformat()),
        )
        conn.commit()


def db_append_audit(entry: dict) -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "INSERT INTO audit_log (entry) VALUES (?)",
            (json.dumps(entry),),
        )
        conn.commit()


def load_state_from_db() -> None:
    """Hydrate in-memory SESSIONS, REVOKED_JTIS, and AUDIT_LOG from SQLite on startup."""
    init_db()
    with sqlite3.connect(DB_PATH) as conn:
        for jti, data_json in conn.execute("SELECT jti, data FROM sessions"):
            SESSIONS[jti] = json.loads(data_json)
        for (jti,) in conn.execute("SELECT jti FROM revoked_jtis"):
            REVOKED_JTIS.add(jti)
        for (entry_json,) in conn.execute("SELECT entry FROM audit_log ORDER BY id ASC"):
            AUDIT_LOG.append(json.loads(entry_json))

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

def _emit_pdp_audit_jsonl(entry: dict) -> None:
    if not PDP_AUDIT_LOG_PATH:
        return
    line = json.dumps(entry, separators=(",", ":")) + "\n"
    if PDP_AUDIT_LOG_PATH == "-":
        import sys
        sys.stdout.write(line)
        sys.stdout.flush()
    else:
        with open(PDP_AUDIT_LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line)

# ---------------------------------------------------------------------------
# Extension Hooks (Zero-Dependency Plugin Points)
# ---------------------------------------------------------------------------
AuditSink = Callable[[dict], None]
ApprovalNotifier = Callable[[dict], None]

AUDIT_SINKS: list[AuditSink] = [_emit_pdp_audit_jsonl]
APPROVAL_NOTIFIERS: list[ApprovalNotifier] = []


def register_audit_sink(sink: AuditSink) -> None:
    """Register a custom audit sink callable receiving each audit entry dict."""
    if sink not in AUDIT_SINKS:
        AUDIT_SINKS.append(sink)


def register_approval_notifier(notifier: ApprovalNotifier) -> None:
    """Register a custom notifier callable fired on new PENDING approvals."""
    if notifier not in APPROVAL_NOTIFIERS:
        APPROVAL_NOTIFIERS.append(notifier)


def _dispatch_audit_sinks(entry: dict) -> None:
    for sink in AUDIT_SINKS:
        try:
            sink(entry)
        except Exception as exc:
            print(f"[OACP] Audit sink error ({getattr(sink, '__name__', sink)}): {exc}", flush=True)


def _dispatch_approval_notifiers(approval: dict) -> None:
    for notifier in APPROVAL_NOTIFIERS:
        try:
            notifier(approval)
        except Exception as exc:
            print(
                f"[OACP] Approval notifier error ({getattr(notifier, '__name__', notifier)}): {exc}",
                flush=True,
            )


def record_audit(
    actor: str,
    chain: list,
    action: str,
    resource: str,
    decision: str,
    reason: str,
    request_id: str | None = None,
) -> str:
    audit_id = f"aud-{uuid.uuid4().hex[:6]}"
    entry = {
        "auditId": audit_id,
        "timestamp": utc_now_iso(),
        "actor": actor,
        "chain": chain,
        "action": action,
        "resource": resource,
        "decision": decision,
        "reason": reason,
    }
    if request_id:
        entry["requestId"] = request_id
    AUDIT_LOG.insert(0, entry)
    db_append_audit(entry)
    _dispatch_audit_sinks(entry)
    return audit_id

def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def mint_signed_token(claims: dict) -> str:
    header = {"alg": "HS256", "typ": "OACP+JWT"}
    h_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64url_encode(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    sig = hmac.new(SIGNING_KEY, signing_input, hashlib.sha256).digest()
    return f"{h_b64}.{p_b64}.{_b64url_encode(sig)}"


def verify_signed_token(token: str) -> tuple[dict | None, str | None]:
    parts = token.split(".")
    if len(parts) != 3:
        return None, "Malformed token structure."
    h_b64, p_b64, sig_b64 = parts
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    expected_sig = _b64url_encode(hmac.new(SIGNING_KEY, signing_input, hashlib.sha256).digest())
    if not hmac.compare_digest(sig_b64, expected_sig):
        return None, "Invalid token signature (tampered or forged)."

    try:
        claims = json.loads(_b64url_decode(p_b64).decode("utf-8"))
    except (ValueError, json.JSONDecodeError):
        return None, "Invalid token payload encoding."

    exp = claims.get("exp")
    if isinstance(exp, (int, float)) and datetime.now(timezone.utc).timestamp() > exp:
        return None, "Token has expired."

    return claims, None

def _resource_is_subset(child_res: str, parent_res: str) -> bool:
    """Return True if child_res is equal to or strictly narrower than parent_res."""
    if child_res == parent_res:
        return True
    if parent_res.endswith("/**"):
        prefix = parent_res[:-2]  # keep trailing slash, e.g. fs:///workspace/project-a/
        return child_res.startswith(prefix)
    if parent_res.endswith("*"):
        prefix = parent_res[:-1]
        return child_res.startswith(prefix)
    return False


def is_attenuated_subset(requested_caps: list, parent_caps: list) -> tuple[bool, str | None]:
    """Verify every requested child capability (resource + actions) is allowed by parent."""
    for child in requested_caps:
        if not isinstance(child, dict):
            return False, f"Malformed capability entry: {child}"

        c_resource = child.get("resource")
        c_actions = child.get("actions")
        if not c_resource or not isinstance(c_actions, list) or not c_actions:
            return False, f"Malformed capability entry: {child}"

        # Every action requested on this resource must be covered by a parent capability
        for c_action in c_actions:
            allowed = any(
                (c_action in p.get("actions", []) or "*" in p.get("actions", []))
                and _resource_is_subset(c_resource, p.get("resource", ""))
                for p in parent_caps
                if isinstance(p, dict)
            )
            if not allowed:
                return (
                    False,
                    f"Privilege escalation denied: '{c_action}' on '{c_resource}' exceeds parent scope.",
                )
    return True, None

def validate_manifest_against_schema(manifest: dict) -> list[str]:
    """Validate a manifest against schemas/manifest-v0.1.schema.json."""
    global MANIFEST_SCHEMA
    if not MANIFEST_SCHEMA:
        MANIFEST_SCHEMA = _load_manifest_schema()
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

SESSIONS["jti-root-001"]["token"] = mint_signed_token({
    "jti": "jti-root-001",
    "sub": SESSIONS["jti-root-001"]["workloadUri"],
    "prf": [],
    "exp": int((now + timedelta(minutes=15)).timestamp()),
})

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
        raw_length = self.headers.get("Content-Length", "0")
        try:
            length = int(raw_length)
        except ValueError:
            raise ValueError("Invalid Content-Length header")

        if length < 0:
            raise ValueError("Negative Content-Length header")
        if length > MAX_BODY_BYTES:
            raise OverflowError(f"Request body exceeds {MAX_BODY_BYTES} bytes")
        if length == 0:
            return {}

        return json.loads(self.rfile.read(length).decode("utf-8"))

    def do_OPTIONS(self):
        self._send_json(204, {})

    def do_GET(self):
        path = self.path.split("?")[0]

        if path.startswith("/v0.1/mgmt/") and not self._is_mgmt_authorized():
            record_audit(
                "unauthenticated",
                [],
                "mgmt:read",
                path,
                "DENY",
                "Missing or invalid OACP_ADMIN_TOKEN.",
            )
            self._send_json(401, {"error": "Unauthorized: valid Bearer token required"})
            return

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

    def _is_mgmt_authorized(self) -> bool:
        """Verify Bearer token for /v0.1/mgmt/* when OACP_ADMIN_TOKEN is configured."""
        if not ADMIN_TOKEN:
            return True  # Open when unset so local dev/existing tests stay backwards-compatible
        auth_header = self.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return False
        supplied_token = auth_header[len("Bearer "):].strip()
        return hmac.compare_digest(supplied_token, ADMIN_TOKEN)

    def do_POST(self):
        path = self.path.split("?")[0]
        if path.startswith("/v0.1/mgmt/") and not self._is_mgmt_authorized():
            record_audit(
                "unauthenticated",
                [],
                "mgmt:access",
                path,
                "DENY",
                "Missing or invalid OACP_ADMIN_TOKEN.",
            )
            self._send_json(401, {"error": "Unauthorized: valid Bearer token required"})
            return
        try:
            body = self._read_json()
        except OverflowError as exc:
            self._send_json(413, {"error": str(exc)})
            return
        except (ValueError, json.JSONDecodeError):
            self._send_json(400, {"error": "Invalid JSON body or Content-Length"})
            return

        # ------------------------------------------------------------------
        # 1. Data Plane Authorization Check (spec/04)
        # ------------------------------------------------------------------
        if path == "/v0.1/authorize":
            req_id = (
                body.get("requestId")
                or self.headers.get("X-Request-ID")
                or f"req-{uuid.uuid4().hex[:8]}"
            )
            actor = body.get("actor", {})
            workload_uri = actor.get("workloadUri", body.get("workloadUri", "oacp://unknown"))
            action = body.get("action", "unknown")
            resource = body.get("resource", "unknown")
            ctx = body.get("context", {})
            raw_token = ctx.get("token")
            if raw_token:
                claims, err = verify_signed_token(raw_token)
                if err:
                    aud = record_audit(
                        workload_uri, [], action, resource, "DENY", err, request_id=req_id
                    )
                    self._send_json(
                        200,
                        {"requestId": req_id, "decision": "DENY", "reason": err, "auditId": aud},
                    )
                    return
                jti = claims["jti"]
                chain = claims.get("prf", []) + [jti]
            else:
                reason = "Missing signed token; fail-closed defaultAction is DENY."
                aud = record_audit(
                    workload_uri, [], action, resource, "DENY", reason, request_id=req_id
                )
                self._send_json(
                    200,
                    {"requestId": req_id, "decision": "DENY", "reason": reason, "auditId": aud},
                )
                return

            # Check active revocation list first (fail-closed)
            if jti in REVOKED_JTIS or any(parent in REVOKED_JTIS for parent in chain):
                reason = "Token or parent token has been revoked."
                aud = record_audit(workload_uri, chain, action, resource, "DENY", reason, request_id=req_id)
                self._send_json(
                    200,
                    {"requestId": req_id, "decision": "DENY", "reason": reason, "auditId": aud},
                )
                return

            session = SESSIONS.get(jti)
            if not session:
                reason = "Unknown session token; defaultAction is DENY."
                aud = record_audit(workload_uri, chain, action, resource, "DENY", reason, request_id=req_id)
                self._send_json(
                    200,
                    {"requestId": req_id, "decision": "DENY", "reason": reason, "auditId": aud},
                )
                return

            # Check if Principal already granted session-scoped approval
            if (jti, action, resource) in SESSION_APPROVALS:
                reason = "Allowed by prior session-scoped Principal approval."
                aud = record_audit(workload_uri, chain, action, resource, "ALLOW", reason, request_id=req_id)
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
                        _dispatch_approval_notifiers(APPROVALS[approval_id])
                        aud = record_audit(
                            workload_uri,
                            chain,
                            action,
                            resource,
                            "SUSPEND_FOR_APPROVAL",
                            f"Escalated as {approval_id}.",
                            request_id=req_id,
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
                    aud = record_audit(workload_uri, chain, action, resource, "ALLOW", reason, request_id=req_id)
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
            aud = record_audit(workload_uri, chain, action, resource, "DENY", reason, request_id=req_id)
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
            db_add_revoked(jti)
            db_save_session(jti, SESSIONS[jti])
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
            SESSIONS[new_jti]["token"] = mint_signed_token({
                "jti": new_jti,
                "sub": SESSIONS[new_jti]["workloadUri"],
                "prf": [],
                "exp": int((issued + timedelta(minutes=15)).timestamp()),
            })
            db_save_session(new_jti, SESSIONS[new_jti])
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
        # 3c. Management API: Delegate Child Session (prf chain)
        # ------------------------------------------------------------------
        if path == "/v0.1/mgmt/sessions/delegate":
            parent_token = body.get("parentToken", "")
            claims, err = verify_signed_token(parent_token)
            if err:
                self._send_json(401, {"error": f"Invalid parentToken: {err}"})
                return

            parent_jti = claims["jti"]
            parent_chain = claims.get("prf", []) + [parent_jti]

            # Fail-closed: cannot delegate from a revoked parent or chain
            if any(j in REVOKED_JTIS for j in parent_chain):
                self._send_json(403, {"error": "Cannot delegate from a revoked session chain."})
                return

            parent_session = SESSIONS.get(parent_jti, {})
            new_index = len(SESSIONS) + 1
            child_jti = f"jti-sub-{new_index:03d}"
            issued = datetime.now(timezone.utc)
            child_workload = body.get(
                "childWorkloadUri",
                f"oacp://local/agent/sub-worker/inst-{200 + new_index}",
            )
            parent_caps = parent_session.get("capabilities", [])
            # Narrower capabilities can be passed; default to parent's if omitted
            child_caps = body.get("capabilities", parent_caps)

            # Fail-closed: verify child_caps is a valid subset of parent_caps
            if not isinstance(child_caps, list):
                self._send_json(400, {"error": "'capabilities' must be a list."})
                return

            ok, att_err = is_attenuated_subset(child_caps, parent_caps)
            if not ok:
                record_audit(
                    claims.get("sub", parent_jti),
                    parent_chain,
                    "session:delegate",
                    "oacp://token/denied-escalation",
                    "DENY",
                    att_err,
                )
                self._send_json(403, {"error": att_err})
                return

            SESSIONS[child_jti] = {
                "jti": child_jti,
                "workloadUri": child_workload,
                "manifestName": parent_session.get("manifestName", "delegated-subtask"),
                "delegationDepth": len(parent_chain),
                "issuedAt": issued.isoformat(),
                "expiresAt": (issued + timedelta(minutes=10)).isoformat(),
                "status": "ACTIVE",
                "capabilities": child_caps,
            }
            SESSIONS[child_jti]["token"] = mint_signed_token({
                "jti": child_jti,
                "sub": child_workload,
                "prf": parent_chain,
                "exp": int((issued + timedelta(minutes=10)).timestamp()),
            })
            db_save_session(child_jti, SESSIONS[child_jti])
            record_audit(
                claims.get("sub", parent_jti),
                parent_chain + [child_jti],
                "session:delegate",
                f"oacp://token/{child_jti}",
                "ALLOW",
                f"Delegated child session (depth {len(parent_chain)}) from {parent_jti}.",
            )
            self._send_json(200, SESSIONS[child_jti])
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


def main():
    load_state_from_db()
    server = ThreadingHTTPServer((HOST, PORT), OACPHandler)
    print(f"OACP v0.1 POC Control Plane running on http://{HOST}:{PORT}")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")
        server.server_close()


if __name__ == "__main__":
    main()