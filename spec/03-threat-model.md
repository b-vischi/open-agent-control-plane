# 03. Threat Model & Trust Boundaries

> **Status:** Draft v0.1

This document defines the threats OACP is designed to mitigate, the trust assumptions required for enforcement, and the scenarios explicitly considered out of scope.

---

## 1. Trust Assumptions

For OACP to enforce its guarantees, the following components MUST remain trusted:

* **The Host Kernel & OS:** The underlying operating system kernel (Linux, macOS, Windows) is assumed uncompromised and capable of enforcing syscall/sandbox isolation.
* **The Control Plane Daemon:** Runs with higher privilege than the Agent runtime and is isolated from Agent memory and filesystem writes.
* **The Principal:** Human operators and organization policies are the root of trust.

The **Agent Runtime**, **LLM Outputs**, **Tool Responses**, and **Sub-Agents** are all explicitly classified as **untrusted**.

---

## 2. In-Scope Threats & Mitigations

| Threat | Description | OACP Mitigation |
| :--- | :--- | :--- |
| **Prompt Injection / Hijacked Intent** | Untrusted data (e.g., a malicious README or webpage) tricks the Agent into executing unintended commands or exfiltrating files. | Decoupled OS/network Data Plane enforces capabilities strictly on actions/resources—regardless of what the LLM believes it should do. |
| **Ambient Credential Theft** | An Agent reads `~/.ssh`, cloud credentials, or host environment variables simply because it runs as the logged-in user. | `inheritHostEnv: false`, explicit `environment.allow` lists, and default-deny filesystem isolation (`defaultAction: DENY`). |
| **Privilege Escalation via Delegation** | Agent A spawns Agent B to perform an action Agent A is not allowed to perform (confused deputy problem). | Monotonic attenuation rules (`02-delegation-and-tokens.md`) reject any child token that widens scope, actions, constraints, or TTL. |
| **Runaway Loops & Resource Abuse** | A malfunctioning Agent rapidly deletes files, spams an external API, or spawns infinite sub-agents. | Scoped constraints (`ttl`, rate limits), `maxDepth` caps, `DRY_RUN` shadow overlays, and active cascading revocation. |
| **Approval Fatigue / Hanging Processes** | Agents overwhelm humans with prompts or hang forever waiting for approval. | Standardized `escalation.timeout` with fail-closed `timeoutAction: DENY`. |
| **Silent Data Exfiltration** | An Agent reads an allowed local file and sends its contents to an unauthorized external domain. | Outbound network traffic is restricted to explicit `net://` URIs and HTTP methods via an egress proxy. |

---

## 3. Out-of-Scope Threats (Non-Goals)

OACP does **not** attempt to solve the following at the Control Plane layer:

* **Compromised Host Kernel or Root Attacker:** If an attacker already has root/kernel access to the host machine, they can disable the Control Plane or Data Plane directly.
* **Semantic Correctness of Allowed Actions:** If an Agent holds `fs:write` on `/workspace/project-a/app.py`, OACP ensures it stays inside that boundary—it cannot guarantee the code written is bug-free or secure.
* **LLM Alignment or Hallucinations:** OACP does not inspect prompts or model weights. It assumes the model *will* eventually make a mistake or be manipulated, and limits the blast radius when it does.
* **Side-Channel Attacks:** Timing, speculative execution, or hardware-level side channels are outside the scope of v0.1.