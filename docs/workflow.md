# FileGuard workflow design

## Control flow
```mermaid
flowchart LR
  A[Download requested] --> B[1. Source check]
  B --> B1[Allow/block list + reputation + first-seen + lookalike]
  B1 --> C[2. SHA-256 hash check]
  C --> C1{Registry status}
  C1 -->|known bad| D[Critical / block / incident ticket]
  C1 -->|known good| E[3. Approval and policy check]
  C1 -->|unknown| E
  E --> F{Explainable score and level}
  F -->|Low| G[Auto-allow + log]
  F -->|Medium| H[Allow + warning + manager notice]
  F -->|High| I[Quarantine + security approval]
  F -->|Critical| D
  G --> J[Append audit event]
  H --> J
  I --> J
  D --> J
```

## State machine
```mermaid
stateDiagram-v2
  [*] --> Requested
  Requested --> Checked: source, hash, policy checks
  Checked --> Allowed: Low / Medium policy
  Checked --> Quarantined: High risk or unknown hash review
  Checked --> Blocked: known-bad hash / Critical
  Quarantined --> Approved: security team decision
  Quarantined --> Rejected: security team decision
  Allowed --> [*]
  Blocked --> [*]
  Approved --> [*]
  Rejected --> [*]
```

Each recorded reviewer action carries actor, UTC timestamp, reason, and item ID. The demo stores audit events in SQLite. High and Critical are flagged by the dashboard; known-bad hashes always force Critical. Unknown hashes are an uncertainty, not proof of maliciousness.

## Policy table
| Level | Score | Outcome | Approval |
|---|---:|---|---|
| Low | 0–29 | Auto-allow and log | None |
| Medium | 30–59 | Allow with warning | Manager notification |
| High | 60–84 | Quarantine | Security team required |
| Critical | 85–100 | Block | Incident response |
