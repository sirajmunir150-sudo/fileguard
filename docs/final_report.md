# Şüpheli Dosya Dağıtımının Önlenmesi: FileGuard

## Abstract
This project designs FileGuard, a defensive and explainable workflow for reviewing file-download metadata. A deterministic synthetic dataset of 10,000 events supports repeatable analysis without collecting, downloading, or executing suspicious content. A Python API applies source, hash, signature, approval, time, and filename rules, then recommends allow, quarantine, or block actions. A responsive security dashboard supports review, policy simulation, and audit visibility. The implementation demonstrates governance and triage; it is not a malware scanner.

## 1. Introduction
Organizations receive files through browsers, email, removable media, and collaboration tools. A single control rarely establishes trust: a known partner may be compromised, a previously unseen hash may be benign, and a trusted-looking filename may conceal an executable extension. Effective defensive practice therefore combines provenance, integrity signals, policy, and accountable review.

## 2. Problem statement
The project addresses the absence of a consistent, auditable process for evaluating file sources and approval status. The target outcome is a repeatable workflow that prioritizes uncertain or high-impact downloads, explains each score contribution, and records human decisions. The scope is intentionally limited to metadata, synthetic records, and governance.

## 3. Background
SHA-256 provides a stable digest for comparing exact byte sequences, but a digest alone says nothing unless compared with a trusted reference. Digital signatures can establish publisher/integrity properties when correctly validated, but a valid signature does not prove that software is safe. Domain reputation and lookalike detection are useful context rather than proof. Risk-based approval applies defense in depth and avoids treating every unfamiliar file as malicious.

## 4. Methodology
A fixed-seed generator creates 10,000 synthetic events with user, department, timestamp, filename, extension, size, source, domain, SHA-256, signature, approval, channel, and ground-truth label fields. Coverage includes double extensions, shared hashes, off-hours, burst flags, newly seen and lookalike domains, unsigned executables, and missing approval. All URLs use reserved/example test domains. Pandas produces summary analyses, while SQLite persists the generated events.

The rule engine adds configured risk points and caps the score at 100. Bands are Low (0–29), Medium (30–59), High (60–84), and Critical (85–100). A known-bad registry match is an overriding critical condition. Every score contribution is returned as a reason with its rule and points.

## 5. Workflow design
The source layer checks source class and domain context. The hash layer compares a SHA-256 identifier to synthetic known-good/known-bad registry status; unknown hashes remain uncertain. The approval layer applies policy: Low auto-allows with logging; Medium allows with a warning; High is quarantined for security approval; Critical is blocked and should trigger incident handling. Quarantine review records actor, time, and reason. Mermaid diagrams and the API expose the stages and state transitions.

## 6. Implementation
The backend uses FastAPI, Pydantic, SQLAlchemy-compatible SQLite access, pandas, and YAML rules. REST endpoints provide aggregate statistics, searchable/paginated logs, detail, live analysis, quarantine review, rule access/update, simulation, audit, and EDA summaries. The React/TypeScript frontend includes an overview dashboard, logs explorer with detail drawer and CSV export, quarantine queue, workflow visualizer, rule tuner, and reports/insights. Docker Compose and GitHub Actions provide reproducible deployment and quality checks.

## 7. Results
The seeded dataset has 10,000 records with an intended 80/15/5 benign/risky/malicious split. The API's simulation endpoint calculates precision, recall, F1, error rates, and a confusion matrix. The interactive Rule Tuner presents those metrics for the actual seeded feature combinations. An observed result should be captured from the running app and reported with the exact policy configuration; metrics are not hard-coded because they should change when weights change. EDA summaries compare source type, domain, extension, department, time-of-day, channel, and approval gaps. Chart annotations describe how to interpret each view.

## 8. Limitations
All events, hashes, and labels are synthetic. No real file is fetched, scanned, or executed. Rule-based scoring is not machine learning and cannot infer payload behavior. Domain-age and reputation values are simplified boolean indicators, and lookalike checks use a small demonstration heuristic. The user-review endpoints are educational and lack production identity, authorization, immutable storage, and notification integrations. The UI's activity chart uses a deterministic illustrative series, whereas other aggregates come from the API. The simulated four-hour review SLA is a policy label, not a latency measurement.

## 9. Conclusion
FileGuard makes file governance visible and explainable: source, hash, and approval checks feed a risk tier and audit-ready decision. A reproducible synthetic dataset enables safe classroom evaluation. The project demonstrates how to build a clear triage interface while communicating uncertainty and avoiding unsafe sample handling.

## 10. Future work
Integrate authenticated identity and role-based approvals; version rules and audit every change; ingest validated enterprise reputation feeds; add privacy-aware telemetry; use a representative anonymized dataset; implement real notification and ticket adapters; and conduct usability and accessibility tests. Any content scanning extension should be isolated, authorized, and separately threat-modeled.
