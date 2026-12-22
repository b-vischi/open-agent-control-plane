# 04. Control Plane ↔ Data Plane Protocol

> **Status:** Draft v0.1

This document defines the request/response wire protocol used by the **Data Plane (Enforcer)** to query the **Control Plane (Daemon)** for authorization decisions, identity issuance, and audit reporting.

---

## 1. Transport

* **Local Host (Default):** JSON messages framed over a local IPC channel:
  * **Linux / macOS:** Unix Domain Socket (e.g., `/var/run/oacp/control-plane.sock` with strict `0600` or dedicated group permissions).
  * **Windows:** Named Pipe (e.g., `\\.\pipe\oacp-control-plane`).
* **Cluster / Remote (Optional):** gRPC over mutually authenticated TLS (mTLS).

Agents MUST NOT have direct write access to the Control Plane socket—only the trusted Data Plane enforcer may connect on an Agent's behalf.

---

## 2. Authorization Check (`POST /v0.1/authorize`)

Whenever the Data Plane intercepts an action (syscall, file open, outbound connection, or sub-agent spawn), it sends an authorization request to the Control Plane and blocks the action until a response arrives.

### Request Payload

```json
{
  "requestId": "req-9f8c2a1b",
  "timestamp": "2026-12-22T18:00:00Z",
  "actor": {
    "workloadUri": "oacp://local/agent/code-reviewer-agent/inst-123",
    "token": "eyJhbGciOiJFZERTQSI..."
  },
  "action": "net:connect",
  "resource": "net://api.github.com:443",
  "context": {
    "httpMethod": "POST",
    "processPid": 4821,
    "parentChain": [
      "jti-root-001"
    ]
  }
}