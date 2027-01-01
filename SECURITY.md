# Security Policy

## Supported Versions

| Version | Supported | Notes |
| --- | --- | --- |
| `v0.1` | Yes | Zero-dependency Python stdlib reference Control Plane, MCP Proxy, and `oacpctl` CLI. |

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities.

Instead, report issues privately via **GitHub Private Vulnerability Reporting** using the **Report a vulnerability** button under this repository's **Security** tab.

When reporting, please include:
* A clear description of the vulnerability and its impact.
* Steps or a minimal script to reproduce it against the current `v0.1` codebase.
* Any suggested fix or mitigation, if you have one.

We aim to acknowledge reports within **48 hours** and provide an initial assessment or remediation plan within **7 days**.

---

## Trust Boundaries & Core Security Guarantees

The Open Agent Control Plane (`v0.1`) is designed around a decoupled **Policy Decision Point (PDP)** (`examples/poc_control_plane.py`) and **Policy Enforcement Point (PEP)** (`examples/mcp_proxy.py`), with the following invariants enforced by the core test suite:

1. **Fail-Closed Enforcement:** If the token is missing, malformed, tampered with, expired, or the Control Plane is unreachable, `mcp_proxy.py` denies the request and never forwards it upstream.
2. **Signed Token Verification:** Session tokens are cryptographically signed and verified on every `/v0.1/authorize` call. Signature tampering is rejected immediately.
3. **Monotonic Attenuation on Delegation:** Child sessions minted via `/v0.1/mgmt/sessions/delegate` cannot widen the actions or resource scopes of their parent session.
4. **Cascading Revocation:** Revoking a parent `jti` immediately invalidates every delegated child session referencing it in its `prf` (proof) chain.
5. **Admin Auth Isolation:** Management endpoints (`/v0.1/mgmt/*`) support Bearer token enforcement via `OACP_ADMIN_TOKEN`.
6. **Bounded Request Sizes:** Oversized request payloads are rejected with `413 Payload Too Large` before policy evaluation.
7. **Error-Isolated Extension Hooks:** Custom `AuditSink` and `ApprovalNotifier` hooks run inside isolated `try/except` blocks so a failing external integration cannot crash the PDP or alter authorization decisions.

---

## Production Hardening Checklist

Before running OACP outside a local development or evaluation environment:

* **Enable Admin Auth:** Always set a strong, randomly generated `OACP_ADMIN_TOKEN` and pass it via `Authorization: Bearer ...` (or `oacpctl --token` / `OACP_ADMIN_TOKEN`).
* **Terminate TLS at a Gateway:** Do not expose `ThreadingHTTPServer` directly to the public internet. Place it behind a hardened reverse proxy (e.g., Envoy, Nginx, Caddy) that handles TLS, rate limiting, and slow-client protection.
* **Protect the Signing Key & State:** Restrict filesystem permissions on the signing key file and SQLite state database, or mount them via a secrets manager/encrypted volume.
* **Inject Upstream Credentials at the Proxy:** Keep downstream API keys out of agent prompts and tokens; let `mcp_proxy.py` inject them only after an `ALLOW` decision.
* **Monitor Audit Logs:** Forward structured JSONL audit logs from both the PDP and the proxy to an immutable, external log store or SIEM (via the `AuditSink` hook).

---

## Known `v0.1` Limitations (Out of Scope)

Because `v0.1` intentionally maintains a **zero-dependency Python stdlib** core for auditability and portability, the following tradeoffs are known and documented:

* **Symmetric Token Signing (`HS256`):** The reference PDP uses HMAC with a shared secret. Multi-service production deployments that require third-party verification without sharing a secret should swap in asymmetric keys (`Ed25519` or `RS256`) with JWKS rotation.
* **Built-in HTTP Server (`http.server`):** Python's `ThreadingHTTPServer` is suitable for local prototyping, sidecars, and conformance testing, but is not hardened for direct, untrusted internet exposure.
* **Single-Node SQLite State:** Persistence is backed by a local SQLite database. High-availability, multi-region deployments should replace the storage layer with a replicated database or distributed state store.