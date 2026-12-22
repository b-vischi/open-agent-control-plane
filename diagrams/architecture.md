# OACP Reference Architecture (v0.1)

This diagram illustrates the trust boundaries and request flow between the **Principal**, **Control Plane**, **Data Plane (Enforcer)**, and **Agent**.

```mermaid
flowchart TB
    Principal["Principal (Human / Org)<br/>Defines policies & approves HITL"]
    
    subgraph CP ["Control Plane (Trusted Daemon)"]
        ID["Identity Issuer<br/>(Ephemeral oacp:// URIs)"]
        PE["Policy Engine<br/>(ALLOW / DENY / SUSPEND / DRY_RUN)"]
        Audit["Audit Log<br/>(Immutable, Secret-Redacted)"]
    end

    subgraph Runtime ["Sandboxed Agent Runtime (Untrusted)"]
        Agent["Agent Instance<br/>(Model-Agnostic)"]
    end

    subgraph DP ["Data Plane (OS & Network Enforcer)"]
        Enforcer["Syscall Sandbox / Overlay FS / Egress Proxy"]
    end

    subgraph Resources ["Protected Resources"]
        FS["Filesystem<br/>fs:///workspace/..."]
        Net["Network<br/>net://api.github.com:443"]
        Proc["OS Processes<br/>proc://exec/..."]
        SubAgent["Sub-Agent<br/>oacp://local/agent/..."]
    end

    Principal -->|"1. Baseline Policy & Manifest"| PE
    ID -->|"2. Short-Lived Identity"| Agent
    Agent -->|"3. Action Request"| Enforcer
    Enforcer -->|"4. AuthZ Check"| PE
    PE -->|"5. Decision"| Enforcer
    PE -->|"HITL Escalation"| Principal
    PE -->|"Record Event"| Audit
    Enforcer -->|"6. Enforced Execution"| Resources
```