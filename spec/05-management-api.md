# 05. Management API (Optional Console & Operations)

> **Status:** Draft v0.1

This document defines the optional **Management API** exposed by the Control Plane daemon for **Principals**, CLI tools, enterprise portals, chatops bots, and the optional OACP Reference Console UI.

Unlike the Data Plane protocol (`04-control-plane-protocol.md`), the Management API is **not** required for runtime enforcement. A Control Plane operating purely headlessly from Git-managed manifests remains fully compliant.

---

## 1. Security & Trust Boundary

* **Principal Authentication Required:** Every endpoint MUST require authenticated Principal credentials (e.g., local admin socket permissions, mTLS client certificate, or short-lived OIDC/bearer token).
* **No Agent Access:** Agent workloads and Data Plane enforcers MUST NOT have access to Management API routes.
* **Audit Everything:** Every state-changing action (`approve`, `deny`, `revoke`) MUST emit an immutable audit record attributed to the acting `principal` identity.

---

## 2. Human-in-the-Loop (HITL) Approvals

Used by UIs, CLIs, or notification bots to resolve `SUSPEND_FOR_APPROVAL` requests before `timeoutSeconds` expires.

### `GET /v0.1/mgmt/approvals?status=pending`
Lists pending escalation requests.

```json
{
  "approvals": [
    {
      "approvalId": "apr-7741",
      "requestId": "req-9f8c2a1b",
      "workloadUri": "oacp://local/agent/facets-sync-agent/inst-402",
      "action": "net:connect",
      "resource": "net://portal.liferay.cloud:443",
      "reason": "Policy requires human approval for POST requests to external APIs.",
      "expiresAt": "2026-12-23T17:35:00Z",
      "timeoutAction": "DENY"
    }
  ]
}