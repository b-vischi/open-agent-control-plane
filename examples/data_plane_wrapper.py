#!/usr/bin/env python3
"""
OACP v0.2 - Minimal Data Plane Enforcer (Wrapper)
Demonstrates fail-closed interception of agent tool calls using signed OACP+JWT tokens.
Zero external dependencies (Python stdlib only).
"""

import json
import urllib.request
import urllib.error

CONTROL_PLANE_URL = "http://localhost:8080"


class OACPAuthorizationError(PermissionError):
    """Raised when the Control Plane denies an action or is unreachable."""


def _http_post(path: str, payload: dict | None = None) -> dict:
    url = f"{CONTROL_PLANE_URL}{path}"
    data = json.dumps(payload or {}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.URLError as exc:
        # Fail-closed: if the Control Plane is down or times out, DENY.
        raise OACPAuthorizationError(
            f"Control Plane unreachable ({exc}); failing closed (DENY)."
        ) from exc


def enforce(token: str, workload_uri: str, action: str, resource: str) -> dict:
    """Ask the Control Plane for a decision before executing any tool call."""
    decision_resp = _http_post(
        "/v0.1/authorize",
        {
            "workloadUri": workload_uri,
            "action": action,
            "resource": resource,
            "context": {"token": token},
        },
    )
    if decision_resp.get("decision") != "ALLOW":
        reason = decision_resp.get("reason", "No reason provided.")
        raise OACPAuthorizationError(f"DENY [{action} -> {resource}]: {reason}")
    return decision_resp


def guarded_read_file(token: str, workload_uri: str, resource_uri: str) -> str:
    """Example protected tool wrapper for fs:read."""
    enforce(token, workload_uri, "fs:read", resource_uri)
    # Only executes if Control Plane explicitly returned ALLOW
    return f"[SIMULATED FILE READ SUCCESS] Read contents of {resource_uri}"


def guarded_write_file(token: str, workload_uri: str, resource_uri: str, content: str) -> str:
    """Example protected tool wrapper for fs:write."""
    enforce(token, workload_uri, "fs:write", resource_uri)
    return f"[SIMULATED FILE WRITE SUCCESS] Wrote {len(content)} bytes to {resource_uri}"


def run_demo() -> None:
    print("=== OACP Data Plane Enforcer Demo ===\n")

    # 1. Mint a fresh signed session from the Control Plane
    session = _http_post("/v0.1/mgmt/sessions/mint")
    token = session["token"]
    workload = session["workloadUri"]
    print(f"Minted session: {session['jti']}")
    print(f"Workload URI:   {workload}\n")

    # 2. Allowed action
    print("Test 1: Allowed fs:read...")
    try:
        result = guarded_read_file(token, workload, "fs:///workspace/project-a/data.csv")
        print(f"  -> {result}\n")
    except OACPAuthorizationError as e:
        print(f"  -> BLOCKED: {e}\n")

    # 3. Denied action (out of scope)
    print("Test 2: Forbidden fs:write...")
    try:
        result = guarded_write_file(token, workload, "fs:///etc/passwd", "hacked")
        print(f"  -> {result}\n")
    except OACPAuthorizationError as e:
        print(f"  -> BLOCKED: {e}\n")

    # 4. Tampered token signature
    print("Test 3: Tampered OACP+JWT signature...")
    bad_token = token[:-1] + ("A" if token[-1] != "A" else "B")
    try:
        result = guarded_read_file(bad_token, workload, "fs:///workspace/project-a/data.csv")
        print(f"  -> {result}\n")
    except OACPAuthorizationError as e:
        print(f"  -> BLOCKED: {e}\n")

    # 5. Delegate a child session (sub-agent)
    print("Test 4: Delegated child session (prf chain)...")
    child = _http_post(
        "/v0.1/mgmt/sessions/delegate",
        {
            "parentToken": token,
            "childWorkloadUri": "oacp://local/agent/sub-worker-01",
        },
    )
    child_token = child["token"]
    child_workload = child["workloadUri"]
    print(f"  -> Delegated {child['jti']} (depth {child['delegationDepth']})")
    try:
        result = guarded_read_file(child_token, child_workload, "fs:///workspace/project-a/data.csv")
        print(f"  -> {result}\n")
    except OACPAuthorizationError as e:
        print(f"  -> BLOCKED: {e}\n")

    # 6. Revoke ONLY the root parent session and verify the child is killed too
    print(f"Test 5: Cascading revocation (killing root {session['jti']})...")
    _http_post("/v0.1/mgmt/revoke", {"jti": session["jti"]})
    try:
        result = guarded_read_file(child_token, child_workload, "fs:///workspace/project-a/data.csv")
        print(f"  -> {result}\n")
    except OACPAuthorizationError as e:
        print(f"  -> BLOCKED: {e}\n")

    # 7. Capability Attenuation: attempt privilege escalation during delegation
    print("Test 6: Capability attenuation (privilege escalation blocked)...")
    fresh_session = _http_post("/v0.1/mgmt/sessions/mint")
    fresh_token = fresh_session["token"]
    try:
        _http_post(
            "/v0.1/mgmt/sessions/delegate",
            {
                "parentToken": fresh_token,
                "childWorkloadUri": "oacp://local/agent/rogue-sub-worker",
                "capabilities": [
                    {
                        "id": "rogue-delete",
                        "resource": "fs:///etc/**",
                        "actions": ["fs:delete"],
                        "onViolation": "DENY",
                    }
                ],
            },
        )
        print("  -> [UNEXPECTED] Escalated delegation was allowed!\n")
    except OACPAuthorizationError as e:
        print(f"  -> BLOCKED: {e}\n")


if __name__ == "__main__":
    run_demo()