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

### Configuration & Reset
- **Custom signing key:** Set `OACP_SIGNING_KEY` (hex string or plain UTF-8) in your environment to override the local `examples/.oacp_key` file.
- **Reset local state:** Stop the server and delete `examples/oacp_state.db` (and optionally `examples/.oacp_key`) to start from a clean slate.

## License
Licensed under the [Apache License 2.0](LICENSE).