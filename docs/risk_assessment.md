# Untrusted file source risk assessment

Scope: defensive governance of organizational file downloads. Likelihood and impact are qualitative for a generic organization and should be recalibrated locally.

| Threat | Likelihood | Impact | Controls |
|---|---|---|---|
| Malware delivery through an attachment or download | Medium | Critical | Endpoint protection, source reputation, hash intelligence, quarantine, least privilege, offline analysis process |
| Phishing attachment impersonating a trusted sender | High | High | Mail filtering, sender authentication, user reporting, domain lookalike detection, approval for executable content |
| Supply-chain compromise of a trusted partner | Low–Medium | Critical | Partner allowlist with expiry, signed artifacts, independent hash verification, change monitoring, scoped access |
| Data exfiltration through unsanctioned file-sharing tools | Medium | High | Egress controls, approved SaaS catalog, DLP, audit events, data classification |
| Shadow IT / unmanaged download channels | High | Medium–High | Inventory, managed browser controls, USB policy, security awareness, clear exception workflow |
| False positive from unfamiliar but legitimate content | Medium | Medium | Risk tiers, human review, explainable reasons, time-bounded allow exception, auditability |

## Prioritized treatment
1. Block known-bad hash matches and create an incident record.
2. Quarantine high-risk/unknown files without executing or opening them.
3. Validate the source before comparing hashes; do not treat allowlisted origins as infallible.
4. Require manager/security approvals according to impact and score.
5. Record policy version and reviewer, and periodically tune using representative, labelled data.

## Safety boundaries
FileGuard in this repository only processes synthetic metadata and fixed synthetic hashes. It does not fetch URLs, inspect real content, run a scanner, detonate files, or execute samples. It is not a malware verdict system.
