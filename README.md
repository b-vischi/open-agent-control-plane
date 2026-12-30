# Open Agent Control Plane (OACP)

> **Status:** Draft / Early Specification (v0.1)

A vendor-neutral, infrastructure-level **Control Plane** and **capability-based permission standard** for autonomous AI agents.

![OACP Reference Console UI](docs/console-ui.png)

## The Problem
Modern AI agents are increasingly given access to operating systems, local filesystems, networks, and other agents. While protocols exist to *connect* agents to tools and each other, there is no open, vendor-neutral standard at the **infrastructure and security layer** to govern *what* an agent is allowed to do, *for how long*, and *under whose authority*.

## Core Goals
* **Vendor-Neutral:** Operates strictly on actions, resources, and cryptographic identities—independent of the underlying LLM, framework, or agent runtime.
* **Capability-Based Security:** Scoped, ephemeral, attenuable grants (least privilege by default) instead of ambient host user permissions.
* **Delegation Chains:** When Agent A delegates a task to Agent B, Agent B can only receive a cryptographic subset of Agent A's permissions.
* **Standardized Escalation (HITL):** Move beyond binary `Allow`/`Deny` crashes with structured states (`ALLOW`, `DENY`, `SUSPEND_FOR_APPROVAL`, `DRY_RUN`).
* **OS & Network Enforcement:** Decoupled policy decisions enforced via native OS sandboxing and egress proxies so a rogue or prompt-injected agent cannot bypass the control plane.

## Repository Structure
* `spec/` — Core specification documents and architectural RFCs.
  * [01. Core Concepts & Terminology](spec/01-core-concepts.md) — Actors, ephemeral identities, capabilities, escalation states, and delegation.
  * [02. Capability Tokens & Delegation](spec/02-delegation-and-tokens.md) — Token structure, monotonic attenuation rules, revocation, and audit attribution.
  * [03. Threat Model & Trust Boundaries](spec/03-threat-model.md) — Trust assumptions, in-scope threats with mitigations, and explicit non-goals.
  * [04. Control Plane ↔ Data Plane Protocol](spec/04-control-plane-protocol.md) — Transport, authorization request/response payloads, escalation callbacks, and fail-closed rules.
  * [05. Management API (Optional)](spec/05-management-api.md) — Endpoints for HITL approvals, active sessions, cascading revocation, audit inspection, and manifest validation.
* `schemas/` — Formal YAML/JSON schemas for capability manifests and wire protocols.
  * [Capability Manifest YAML Schema (v0.1)](schemas/manifest-v0.1.yaml) — Declarative manifest with fail-closed defaults, env allowlists, escalation timeouts, and audit settings.
  * [Capability Manifest JSON Schema (v0.1)](schemas/manifest-v0.1.schema.json) — Machine-readable schema for validating YAML/JSON manifests.
* `diagrams/` — Architecture and sequence diagrams.
  * [OACP Reference Architecture (v0.1)](diagrams/architecture.md) — Mermaid flowchart of trust boundaries and request flow.
  * [Authorization & Escalation Sequence (v0.1)](diagrams/sequence-authz.md) — Mermaid sequence diagram tracing `ALLOW`, `DENY`, and `SUSPEND_FOR_APPROVAL` flows.
* `examples/` — Reference implementations and local testing utilities.
  * [POC Control Plane Server](examples/poc_control_plane.py) — Lightweight, zero-dependency Python server implementing both the Data Plane authorization protocol (`spec/04`) and the optional Management API (`spec/05`), backed by SQLite persistence (`examples/oacp_state.db`) for sessions, revocations, and audit logs.
  * [MCP Proxy Adapter](examples/mcp_proxy.py) — Zero-dependency "tollbooth" proxy on `http://127.0.0.1:8081/mcp` that intercepts JSON-RPC 2.0 MCP calls, checks `/v0.1/authorize`, blocks `DENY` / `SUSPEND_FOR_APPROVAL`, and forwards `ALLOW` requests upstream.
  * [Mock Upstream MCP Server](examples/mock_mcp_server.py) — Minimal local MCP server on `http://127.0.0.1:8082/mcp` for testing the proxy end-to-end without external APIs or credentials.
* `ui/` — Optional Reference UI.
  * [Reference Console UI](ui/index.html) — Single-file web console connecting to the Management API (`http://127.0.0.1:8080`) for simulating Data Plane requests, viewing delegation trees (`delegationDepth` nesting), resolving `SUSPEND_FOR_APPROVAL` escalations, validating manifests, filtering audit logs, and triggering session revocation. Not required for headless operation.

## Quickstart (Local POC)

Requires Python 3.10+ (stdlib only—no external packages).

1. **Start the Control Plane:**
   ```bash
   python examples/poc_control_plane.py
   ```
   On first run, this creates two gitignored local files:
   - `examples/oacp_state.db` — SQLite store for sessions, revocation lists, and audit logs.
   - `examples/.oacp_key` — Auto-generated HMAC-SHA256 signing key so issued tokens remain valid across restarts.

2. **Open the Reference Console UI:**
   Open `ui/index.html` in a browser to mint/revoke sessions, inspect the delegation tree, validate manifests, approve HITL escalations, and filter the audit log.

3. **Run the Data Plane demo (optional):**
   ```bash
   python examples/data_plane_wrapper.py
   ```

## Running Locally & Configuration

### Editable Install
Install the package locally so the CLI entrypoints (`oacp-control-plane` and `oacp-proxy`) are available:

```powershell
pip install -e .
```

### Docker Compose
To build and run both services together:

```powershell
docker compose up --build
```

The Compose setup wires `mcp-proxy` (`:8081`) to `control-plane` (`:8080`) over the internal Docker network using service names (`http://control-plane:8080/v0.1/authorize`).

### Environment Variables (`mcp-proxy`)

| Variable | Default | Description |
| :--- | :--- | :--- |
| `CONTROL_PLANE_URL` | `http://127.0.0.1:8080/v0.1/authorize` | Authorization endpoint for the OACP Control Plane (PDP). |
| `UPSTREAM_MCP_URL` | `http://127.0.0.1:8082/mcp` | Target upstream MCP server URL for approved requests. |
| `OACP_AUDIT_LOG` | `audit.jsonl` | Path for structured JSONL audit logs. Set to `-` to stream logs to `stdout` (recommended for containers). |
| `UPSTREAM_AUTH_HEADER` | `Authorization` | Header name used when injecting upstream credentials. |
| `UPSTREAM_API_KEY` | *(empty)* | Secret injected into `UPSTREAM_AUTH_HEADER` only after Control Plane approval. Automatically prefixes `Bearer ` when using `Authorization` unless already present. |

### Optional: Test the MCP Proxy Adapter (3-Terminal Demo)

With `examples/poc_control_plane.py` already running on `:8080`, start the mock upstream server and the proxy in two additional terminals:

1. **Start the Mock Upstream MCP Server (`:8082`):**
   ```bash
   python examples/mock_mcp_server.py
   ```
2. **Start the MCP Proxy ("Tollbooth", `:8081`):**
   ```bash
   python examples/mcp_proxy.py
   ```
3. **Send a test request through the proxy (`:8081`):**
   Grab the active `jti-root-001` token from the Control Plane (PowerShell):
   ```powershell
   $token = (Invoke-RestMethod -Uri "[http://127.0.0.1:8080/v0.1/mgmt/sessions](http://127.0.0.1:8080/v0.1/mgmt/sessions)").sessions |
       Where-Object { $_.jti -eq "jti-root-001" } |
       Select-Object -ExpandProperty token
   ```
   - **`ALLOW` (`read_file`):** forwards to `:8082` and returns the mock tool output.
   - **`DENY` (`delete_database`):** returns HTTP `403` (`-32003`); `:8082` is never called.
   - **`SUSPEND_FOR_APPROVAL` (`connect_vendor`):** returns HTTP `403` (`-32001`) with an `approvalId` queued in `ui/index.html`; `:8082` is never called until approved.

### Configuration & Reset
- **Custom signing key:** Set `OACP_SIGNING_KEY` (hex string or plain UTF-8) in your environment to override the local `examples/.oacp_key` file.
- **Reset local state:** Stop the server and delete `examples/oacp_state.db` (and optionally `examples/.oacp_key`) to start from a clean slate.

### Control Plane (PDP) Hardening & Configuration

The Proof-of-Concept Control Plane (`examples/poc_control_plane.py`) remains strictly Python stdlib-only and supports the following optional environment variables:

| Environment Variable | Default | Description |
| :--- | :--- | :--- |
| `OACP_ADMIN_TOKEN` | *(unset / open)* | When set, all `GET` and `POST` requests to `/v0.1/mgmt/*` require an `Authorization: Bearer <token>` header validated in constant time (`hmac.compare_digest`). Unauthenticated requests return `401 Unauthorized`. |
| `OACP_MAX_BODY_BYTES` | `65536` (64 KB) | Maximum allowed `Content-Length` for incoming JSON request bodies. Oversized payloads return `413 Payload Too Large` before parsing; negative or non-integer values return `400 Bad Request`. |
| `OACP_PDP_AUDIT_LOG` | *(unset / disabled)* | Path for structured JSONL audit log output (e.g., `pdp_audit.jsonl`). Set to `-` to stream JSONL entries directly to `stdout` for container log collectors. Complements the in-memory and SQLite audit stores. |

#### Example: Running with Hardening Enabled (PowerShell)

```powershell
$env:OACP_ADMIN_TOKEN = "replace-with-a-strong-random-token"
$env:OACP_MAX_BODY_BYTES = "65536"
$env:OACP_PDP_AUDIT_LOG = "pdp_audit.jsonl"

python examples/poc_control_plane.py

## License
Licensed under the [Apache License 2.0](LICENSE).