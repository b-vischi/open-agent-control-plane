# 02. Capability Tokens & Delegation

> **Status:** Draft v0.1

This document specifies how OACP represents, attenuates, verifies, and revokes capability grants across single-agent and multi-agent workflows.

---

## 1. Design Principles

* **Self-Contained & Verifiable:** Tokens carry enough cryptographic proof for the Data Plane or Control Plane to verify *who* issued the grant and *what* it allows without trusting the Agent's claims.
* **Monotonic Attenuation:** Any derived (delegated) token can only *restrict* scope, actions, constraints, or lifetime—never expand them.
* **Short-Lived by Default:** Tokens are bound to a specific session and expire automatically (e.g., 5–15 minutes) to minimize the blast radius of a leaked token.

---

## 2. Token Structure (Conceptual)

An OACP Capability Token is inspired by **Macaroons** and **UCANs** (User Controlled Authorization Networks). At a high level, a root token issued by the Control Plane contains:

* **`jti` (Token ID):** Unique identifier for audit logs and revocation.
* **`iss` (Issuer):** The Principal or Control Plane identity that signed the token.
* **`sub` (Subject):** The Agent workload URI receiving the grant (e.g., `oacp://local/agent/code-reviewer-agent/inst-123`).
* **`exp` (Expiration):** Unix timestamp when the token becomes invalid.
* **`cap` (Capabilities):** Array of allowed `{ resource, actions, constraints }` objects.
* **`prf` (Proof / Parent Reference):** Optional reference or signature chain linking back to a parent token (empty for root tokens).
* **`sig` (Signature):** Cryptographic signature from the issuer's private key (e.g., Ed25519).

---

## 3. Attenuation Rules (Agent A -> Agent B)

When Agent A delegates a subtask to Agent B, the Control Plane (or Agent A holding a delegatable key) mints a **child token** with `prf` pointing to Agent A's token. Before honoring the child token, the verifier MUST confirm all five invariants:

1. **Resource Narrowing:** Every resource URI in the child token is equal to or a strict subpath/subset of a resource in the parent token.
   * *Valid:* `fs:///workspace/project-a/**` -> `fs:///workspace/project-a/docs/**`
   * *Invalid:* `fs:///workspace/project-a/**` -> `fs:///workspace/**`
2. **Action Narrowing:** Every action in the child token exists in the parent token for that resource.
   * *Valid:* `[fs:read, fs:write]` -> `[fs:read]`
   * *Invalid:* `[fs:read]` -> `[fs:read, fs:delete]`
3. **Constraint Tightening:** Constraints can only become stricter (e.g., lower `maxFileSizeBytes`, fewer allowed HTTP methods).
4. **TTL Bounding:** Child `exp` MUST be less than or equal to parent `exp`.
5. **Depth Bounding:** Delegation depth MUST NOT exceed the parent manifest's `maxDepth`.

If *any* check fails, the Control Plane rejects the token and emits `DENY`.

---

## 4. Revocation

Because autonomous agents can get stuck in loops or behave unexpectedly, OACP supports two revocation mechanisms:

* **Passive (Expiration):** Tokens expire naturally via `exp`. No global state lookup is required.
* **Active (Cascading Revocation List):** The Control Plane maintains a local revocation set of `jti` values. If a Principal revokes Agent A's root token ID, any child token whose `prf` chain includes that `jti` is immediately rejected.

---

## 5. Audit Attribution

Every enforcement decision written to the Control Plane audit log MUST record:

* `actor`: The `sub` URI of the agent that attempted the action.
* `chain`: Ordered list of `jti` / issuer URIs from the root Principal down to the acting agent.
* `action` & `resource`: The exact operation requested.
* `decision`: `ALLOW`, `DENY`, `SUSPEND_FOR_APPROVAL`, or `DRY_RUN`.