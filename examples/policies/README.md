# Sample OACP v0.1 Policy Manifests

Starter manifests in this directory demonstrate common capability, approval, and delegation patterns validated against `schemas/manifest-v0.1.schema.json`.

## Included Manifests

- **`approval-gated-ops.json`** — Pairs allowed reads/checks with `SUSPEND_FOR_APPROVAL` escalation on higher-risk operations.
- **`delegated-child-docs.json`** — Illustrates attenuated child-session capabilities (`prf` chain narrowing) that cannot exceed parent scope.
- **`read-only-analyst.json`** — Scoped read access with default-deny posture for non-matching resources or write actions.

## Validation

Run against the control plane (`POST /v0.1/mgmt/manifests/validate`):

```powershell
python examples\oacpctl.py manifest validate examples\policies\approval-gated-ops.json
python examples\oacpctl.py manifest validate examples\policies\delegated-child-docs.json
python examples\oacpctl.py manifest validate examples\policies\read-only-analyst.json
```

## Conventions

- Keep `environment.inheritHostEnv` set to `false`.
- Treat `DENY` as the fallback when no capability matches or when a token/parent in the chain is revoked.
- Double-check exact `actions` and `onViolation` enum values in `schemas/manifest-v0.1.schema.json` before adding new templates.