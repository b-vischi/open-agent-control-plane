#!/usr/bin/env python3
"""
oacpctl — Zero-dependency CLI for the OACP v0.1 Control Plane.

Environment variables:
  OACP_PDP_URL      Base URL of the Control Plane (default: http://127.0.0.1:8080)
  OACP_ADMIN_TOKEN  Optional Bearer token for /v0.1/mgmt/* endpoints

Usage:
  python examples/oacpctl.py [--url URL] [--token TOKEN] [--json] <command> ...
"""

from pathlib import Path
import argparse
import json
import os
import sys
import urllib.error
import urllib.request

DEFAULT_PDP_URL = os.environ.get("OACP_PDP_URL", "http://127.0.0.1:8080").rstrip("/")
DEFAULT_ADMIN_TOKEN = os.environ.get("OACP_ADMIN_TOKEN", "")


class OACPClientError(RuntimeError):
    """Raised when the Control Plane returns an HTTP error or is unreachable."""

    def __init__(self, message: str, status: int | None = None, body: dict | None = None):
        super().__init__(message)
        self.status = status
        self.body = body or {}


def request_json(
    method: str,
    base_url: str,
    path: str,
    payload: dict | None = None,
    token: str = "",
    timeout: int = 5,
) -> dict:
    """Send a JSON HTTP request to the Control Plane and return the decoded response."""
    url = f"{base_url.rstrip('/')}{path}"
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8")
        try:
            body = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            body = {"error": raw}
        detail = body.get("error", err.reason)
        raise OACPClientError(f"HTTP {err.code}: {detail}", status=err.code, body=body) from err
    except urllib.error.URLError as err:
        raise OACPClientError(f"Control Plane unreachable at {url}: {err.reason}") from err


def print_output(data: dict, as_json: bool, fallback_text: str | None = None) -> None:
    """Print raw JSON when --json is set, otherwise print human-readable text."""
    if as_json or fallback_text is None:
        print(json.dumps(data, indent=2))
    else:
        print(fallback_text)

def cmd_sessions_list(args: argparse.Namespace) -> int:
    data = request_json("GET", args.url, "/v0.1/mgmt/sessions", token=args.token)
    sessions = data.get("sessions", [])
    lines = [
        f"{s.get('jti', '?'):<14} {s.get('status', '?'):<8} "
        f"depth={s.get('delegationDepth', 0)}  {s.get('workloadUri', '')}"
        for s in sessions
    ]
    print_output(data, args.as_json, "\n".join(lines) or "No sessions found.")
    return 0


def cmd_sessions_mint(args: argparse.Namespace) -> int:
    data = request_json("POST", args.url, "/v0.1/mgmt/sessions/mint", {}, token=args.token)
    text = (
        f"Minted session: {data.get('jti')}\n"
        f"Workload:       {data.get('workloadUri')}\n"
        f"Token:          {data.get('token')}"
    )
    print_output(data, args.as_json, text)
    return 0


def cmd_sessions_delegate(args: argparse.Namespace) -> int:
    payload: dict = {"parentToken": args.parent_token}
    if args.workload_uri:
        payload["childWorkloadUri"] = args.workload_uri
    if args.caps:
        caps_path = Path(args.caps)
        if not caps_path.exists():
            print(f"Error: Capabilities file not found: {caps_path}", file=sys.stderr)
            return 1
        try:
            payload["capabilities"] = json.loads(caps_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            print(f"Error: Invalid JSON in {caps_path}: {exc}", file=sys.stderr)
            return 1

    data = request_json("POST", args.url, "/v0.1/mgmt/sessions/delegate", payload, token=args.token)
    text = (
        f"Delegated session: {data.get('jti')} (depth={data.get('delegationDepth')})\n"
        f"Workload:          {data.get('workloadUri')}\n"
        f"Token:             {data.get('token')}"
    )
    print_output(data, args.as_json, text)
    return 0


def cmd_approvals_list(args: argparse.Namespace) -> int:
    data = request_json("GET", args.url, "/v0.1/mgmt/approvals", token=args.token)
    approvals = data.get("approvals", [])
    lines = [
        f"{a.get('approvalId', '?'):<12} {a.get('action', '?'):<12} "
        f"{a.get('resource', '')}  ({a.get('reason', '')})"
        for a in approvals
    ]
    print_output(data, args.as_json, "\n".join(lines) or "No pending approvals.")
    return 0


def cmd_approvals_resolve(args: argparse.Namespace) -> int:
    payload = {
        "decision": args.decision,
        "scope": args.scope,
        "comment": args.comment,
    }
    path = f"/v0.1/mgmt/approvals/{args.approval_id}/resolve"
    data = request_json("POST", args.url, path, payload, token=args.token)
    text = (
        f"Resolved {data.get('approvalId')}: {data.get('decision')} "
        f"(scope={data.get('scope')})"
    )
    print_output(data, args.as_json, text)
    return 0


def cmd_revoke(args: argparse.Namespace) -> int:
    payload = {"jti": args.jti, "reason": args.reason}
    data = request_json("POST", args.url, "/v0.1/mgmt/revoke", payload, token=args.token)
    text = f"Revoked {data.get('jti')} -> {data.get('status')} at {data.get('timestamp')}"
    print_output(data, args.as_json, text)
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    data = request_json("GET", args.url, "/v0.1/mgmt/audit", token=args.token)
    events = data.get("events", [])
    if args.limit is not None:
        events = events[: args.limit]
    output = {"events": events}
    lines = [
        f"{e.get('timestamp', '')}  {e.get('decision', '?'):<20} "
        f"{e.get('action', '?'):<15} {e.get('resource', '')}"
        for e in events
    ]
    print_output(output, args.as_json, "\n".join(lines) or "No audit events.")
    return 0


def cmd_manifest_validate(args: argparse.Namespace) -> int:
    manifest_path = Path(args.path)
    if not manifest_path.exists():
        print(f"Error: Manifest file not found: {manifest_path}", file=sys.stderr)
        return 1
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print(f"Error: Invalid JSON in {manifest_path}: {exc}", file=sys.stderr)
        return 1

    data = request_json("POST", args.url, "/v0.1/mgmt/manifests/validate", manifest, token=args.token)
    valid = data.get("valid", False)
    if valid:
        text = f"VALID ({data.get('validator')} against {data.get('schema')})"
    else:
        errs = "\n".join(f"  - {e}" for e in data.get("errors", []))
        text = f"INVALID ({data.get('validator')} against {data.get('schema')}):\n{errs}"

    print_output(data, args.as_json, text)
    return 0 if valid else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="oacpctl",
        description="Zero-dependency operator CLI for the OACP v0.1 Control Plane.",
    )
    parser.add_argument(
        "--url",
        default=DEFAULT_PDP_URL,
        help="Control Plane base URL (default: %(default)s or OACP_PDP_URL).",
    )
    parser.add_argument(
        "--token",
        default=DEFAULT_ADMIN_TOKEN,
        help="Admin Bearer token for /v0.1/mgmt/* (default: OACP_ADMIN_TOKEN).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Output raw JSON responses for scripting/piping.",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)
    # sessions
    p_sessions = subparsers.add_parser("sessions", help="Manage workload sessions.")
    s_sub = p_sessions.add_subparsers(dest="sessions_cmd", required=True)

    p_s_list = s_sub.add_parser("list", help="List active and revoked sessions.")
    p_s_list.set_defaults(func=cmd_sessions_list)

    p_s_mint = s_sub.add_parser("mint", help="Mint a new root session token.")
    p_s_mint.set_defaults(func=cmd_sessions_mint)

    p_s_del = s_sub.add_parser("delegate", help="Delegate a narrowed child session.")
    p_s_del.add_argument("--parent-token", required=True, help="Signed parent token.")
    p_s_del.add_argument("--caps", help="Path to JSON file containing capabilities list.")
    p_s_del.add_argument("--workload-uri", help="Optional workload URI for the child.")
    p_s_del.set_defaults(func=cmd_sessions_delegate)

    # approvals
    p_approvals = subparsers.add_parser("approvals", help="Manage HITL approvals.")
    a_sub = p_approvals.add_subparsers(dest="approvals_cmd", required=True)

    p_a_list = a_sub.add_parser("list", help="List pending approvals.")
    p_a_list.set_defaults(func=cmd_approvals_list)

    p_a_res = a_sub.add_parser("resolve", help="Resolve a pending approval.")
    p_a_res.add_argument("approval_id", help="Approval ID (e.g., apr-1234).")
    p_a_res.add_argument("--decision", choices=["ALLOW", "DENY"], required=True)
    p_a_res.add_argument("--scope", choices=["once", "session"], default="once")
    p_a_res.add_argument("--comment", default="", help="Optional operator note.")
    p_a_res.set_defaults(func=cmd_approvals_resolve)

    # revoke
    p_revoke = subparsers.add_parser("revoke", help="Revoke a session (cascading kill switch).")
    p_revoke.add_argument("jti", help="Session JTI to revoke (e.g., jti-root-001).")
    p_revoke.add_argument("--reason", default="Revoked via oacpctl.")
    p_revoke.set_defaults(func=cmd_revoke)

    # audit
    p_audit = subparsers.add_parser("audit", help="View recent audit log events.")
    p_audit.add_argument("--limit", type=int, default=20, help="Max events to show.")
    p_audit.set_defaults(func=cmd_audit)

    # manifest
    p_manifest = subparsers.add_parser("manifest", help="Manifest operations.")
    m_sub = p_manifest.add_subparsers(dest="manifest_cmd", required=True)

    p_m_val = m_sub.add_parser("validate", help="Validate a manifest JSON file.")
    p_m_val.add_argument("path", help="Path to manifest JSON file.")
    p_m_val.set_defaults(func=cmd_manifest_validate)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not hasattr(args, "func"):
        parser.error("No command handler registered.")

    try:
        return args.func(args)
    except OACPClientError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())