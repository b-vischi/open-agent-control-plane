# Open Agent Control Plane (OACP)

> **Status:** Draft / Early Specification (v0.1)

A vendor-neutral, infrastructure-level **Control Plane** and **capability-based permission standard** for autonomous AI agents.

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
* `schemas/` — Formal YAML/JSON schemas for capability manifests and wire protocols.
* `diagrams/` — Architecture and sequence diagrams.

## License
Licensed under the [Apache License 2.0](LICENSE).