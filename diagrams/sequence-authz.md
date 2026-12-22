# Authorization & Escalation Sequence (v0.1)

This sequence diagram traces how the **Data Plane (Enforcer)** and **Control Plane (Daemon)** handle an intercepted agent action—including `ALLOW`, `DENY`, and the asynchronous `SUSPEND_FOR_APPROVAL` human-in-the-loop (HITL) flow defined in [`spec/04-control-plane-protocol.md`](../spec/04-control-plane-protocol.md).

```mermaid
sequenceDiagram
    autonumber
    participant Agent as Agent Instance<br/>(Untrusted)
    participant DP as Data Plane<br/>(Enforcer)
    participant CP as Control Plane<br/>(Policy Daemon)
    participant Audit as Audit Log
    participant Principal as Principal<br/>(Human Operator)
    participant Res as Protected Resource<br/>(net://api.github.com:443)

    Agent->>DP: Attempt action (net:connect, POST)
    Note over DP: Operation paused<br/>until decision arrives

    DP->>CP: POST /v0.1/authorize<br/>(workloadUri, token, action, resource)
    CP->>CP: Verify signature, exp,<br/>revocation list & manifest policy

    alt Decision: ALLOW
        CP->>Audit: Write event (ALLOW)
        CP-->>DP: 200 OK { decision: "ALLOW" }
        DP->>Res: Forward request
        Res-->>DP: Response
        DP-->>Agent: Return result
    else Decision: DENY (or CP unreachable / timeout)
        CP->>Audit: Write event (DENY)
        CP-->>DP: 200 OK { decision: "DENY", reason }
        DP-->>Agent: Return OACP_DENIED error
    else Decision: SUSPEND_FOR_APPROVAL
        CP->>Audit: Write event (SUSPEND_FOR_APPROVAL)
        CP-->>DP: 200 OK { decision: "SUSPEND_FOR_APPROVAL", approvalId, timeoutSeconds }
        CP->>Principal: Notify HITL escalation (apr-7741)

        alt Approved before timeout
            Principal->>CP: Approve (scope: "once" or "session")
            CP->>Audit: Write resolution (ALLOW)
            CP-->>DP: Async callback { approvalId, decision: "ALLOW", scope }
            DP->>Res: Forward request
            Res-->>DP: Response
            DP-->>Agent: Return result
        else Denied or timeout expires
            CP->>Audit: Write resolution (DENY)
            CP-->>DP: Async callback { approvalId, decision: "DENY" }
            DP-->>Agent: Return OACP_DENIED error
        end
    end

```