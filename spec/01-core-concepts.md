# 01. Core Concepts & Terminology

> **Status:** Draft v0.1

This document defines the foundational entities, trust boundaries, and primitives for the Open Agent Control Plane (OACP).

---

## 1. Architectural Actors

* **Principal (Human or Organization):** The ultimate root of authority. A Principal authorizes the Control Plane and defines baseline policies.
* **Agent:** An autonomous process driven by an LLM or decision engine that requests actions against resources. OACP treats the Agent as *untrusted by default*.
* **Control Plane (Policy & Identity Daemon):** The trusted local or cluster component responsible for issuing agent identities, evaluating capability requests against policy, handling human-in-the-loop (HITL) escalations, and writing audit logs.
* **Data Plane (Enforcer):** The OS- or network-level mechanism (e.g., syscall sandbox, filesystem overlay, egress proxy) that intercepts actions and enforces the Control Plane's decision.
* **Resource:** Any protected target an Agent attempts to interact with—such as a local file path, OS process, network endpoint, environment variable, or another Agent's API.

---

## 2. Agent Identity

Agents MUST NOT inherit the ambient permissions of the host user account running them. Instead, every running agent instance is assigned a **short-lived cryptographic identity** by the Control Plane upon startup.

* **Format:** URI-based workload identity (modeled on SPIFFE conventions), e.g.:
  ```text
  oacp://local/agent/<agent-name>/<instance-id>
  ```

  ---

## 3. Capabilities, Actions & Resources

Rather than assigning broad roles (e.g., "Admin" or "Developer"), OACP uses **capability-based grants**. Every permission is scoped to a specific **Action** on a specific **Resource**, bounded by optional **Constraints**.

* **Resource URI:** Identifies the target system object using a normalized scheme:
  * Filesystem: `fs:///workspace/project-a/**`
  * Network: `net://api.github.com:443`
  * Process/OS: `proc://exec/git`
  * Inter-Agent: `oacp://local/agent/code-reviewer`
* **Actions:** Discrete verbs describing *what* the Agent can do on that Resource (e.g., `fs:read`, `fs:write`, `fs:delete`, `net:connect`, `proc:spawn`, `agent:invoke`).
* **Constraints:** Guardrails attached to a grant—such as expiration time (`ttl`), rate limits, maximum file size, or HTTP methods (`GET` only).

---

## 4. Decision & Escalation States

Whenever the Data Plane intercepts an Agent's action, the Control Plane evaluates the Agent's active capabilities against policy and returns one of four standardized states:

* **`ALLOW`:** The action is permitted and proceeds silently. An audit record is written.
* **`DENY`:** The action is hard-blocked. The Data Plane returns a structured error so the Agent can reason about the refusal without crashing.
* **`SUSPEND_FOR_APPROVAL`:** Execution is paused while the Control Plane notifies the Principal for a human-in-the-loop (HITL) decision (approve once, approve for session, or deny).
* **`DRY_RUN`:** The action executes inside an isolated shadow environment (e.g., a copy-on-write overlay filesystem) so the Principal can review the diff before committing changes to the real OS.

---

## 5. Delegation & Attenuation Chains

When Agent A spawns or invokes Agent B to complete a subtask, Agent B does not automatically inherit Agent A's full permissions. Instead, OACP enforces **monotonic attenuation** across delegation chains.

* **Subset Rule:** A delegated capability token can only *narrow* (never widen) the parent Agent's scope. For example, if Agent A holds `fs:read` and `fs:write` on `fs:///workspace/project-a/**`, it can delegate `fs:read` on `fs:///workspace/project-a/docs/**` to Agent B, but it cannot delegate `fs:delete` or grant access to a different directory.
* **Cryptographic Lineage:** Every delegated grant carries a signed reference to its parent grant, forming a verifiable chain back to the original Principal:
  ```text
  Principal -> Agent A (read/write, 30m) -> Agent B (read-only, 5m)