# Contributing to OACP (Open Agent Control Plane)

Thank you for contributing to OACP! Because this is an open, vendor-neutral security specification, changes follow a few core principles to keep the standard minimal, auditable, and headless-first.

## Core Design Principles
1. **Fail-Closed by Default:** Every capability rule, timeout, and error path must default to `DENY`.
2. **Headless-First:** Core specifications (`spec/01`–`spec/04`) must never depend on a specific UI framework, vendor, cloud provider, or management portal. Optional console tooling belongs strictly behind the Management API (`spec/05`).
3. **No Ambient Inheritance:** Manifests must explicitly disallow environment inheritance (`inheritHostEnv: false`).
4. **Vendor Neutrality:** Use generic URI schemes (`net://`, `fs://`, `db://`) and avoid coupling the core spec to specific commercial products.

## Proposing Changes
* **Typos, Clarifications & Examples:** Open a Pull Request directly with a brief description of the fix.
* **Spec Changes (v0.1.x+):** Open a GitHub Issue using the RFC template (or submit a draft under `rfcs/`) before opening a Pull Request that modifies `spec/` or `schemas/`.
* **Schema & POC Changes:** Ensure updates to `schemas/manifest-v0.1.schema.json` remain consistent with `examples/poc_control_plane.py` and `ui/index.html`.