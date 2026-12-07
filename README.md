# 🛡️ FileGuard — Trust every download

**Suspicious File Distribution Prevention** · Defensive, explainable download governance for a synthetic 10,000-event dataset.

> **Safety:** No real malware or suspicious file is created, fetched, or run. URLs use `example.com`/`.test`; hashes and events are synthetic. FileGuard evaluates metadata only and is not antivirus or a malware verdict service.

## Product overview
FileGuard combines three layers—source reputation, SHA-256 registry status, and risk-based approval—into an auditable decision. A responsive light-default security console provides six workflows: Overview, Logs Explorer, Quarantine Queue, Workflow Visualizer, Rule Tuner, and Reports & Insights.

### Highlights
- Deterministic 10,000-record CSV + SQLite generator (seed `20261207`) with intentional edge cases.
- Explainable YAML-configured 0–100 risk score; known-bad hashes are always Critical.
- FastAPI endpoints for stats, logs, analysis, quarantine, rules, simulation, audit, and EDA.
- Search/filter/pagination, investigation drawer, SHA-256 copy, CSV export, queue review, and dashboard charts.
- Baseline evaluation: precision, recall, F1, FPR/FNR, confusion matrix, simulated review time, and tuned-vs-baseline comparison.
- Docker Compose, Makefile, pytest, and GitHub Actions CI.

## Dashboard screenshots
The Playwright end-to-end suite captures the actual app pages in `docs/screenshots/`.

![FileGuard overview](docs/screenshots/overview.png)

Additional captures: [Logs](docs/screenshots/logs-explorer.png) · [Quarantine](docs/screenshots/quarantine.png) · [Workflow](docs/screenshots/workflow.png) · [Rule tuner](docs/screenshots/rule-tuner.png) · [Reports](docs/screenshots/reports-insights.png) · [Mobile overview](docs/screenshots/mobile-overview.png).

## Quick start (3 commands)
Requirements: Python 3.11+, Node.js 20+.

```bash
make setup
make data
make dev
```
Open the Vite URL printed by the frontend (normally `http://localhost:5173`). The API runs on `http://localhost:8000`; interactive Swagger is at `/docs`. The API initializes a local SQLite database and seeds it on first start.

### Easiest user test
1. Open the dashboard and click **Try safe demo** on Overview.
2. FileGuard analyzes a made-up `invoice_update.pdf.exe` record and shows the decision, score, and reasons.
3. Try **Workflow Visualizer → Run sample** for the animated stages, or **Logs Explorer** to search the seeded records.

No file upload, internet download, or malware sample is needed. For an API check, open `http://localhost:8000/docs` and try `POST /api/analyze` with a made-up SHA-256 string (`a` repeated 64 times).

Alternatively run the container stack:
```bash
make docker-up
```
Open `http://localhost:8080`. The API is available on port 8000. Note: the static frontend's default API URL is `http://localhost:8000`; for a remote deployment, build with `VITE_API_URL` set to the API's reachable URL and configure CORS.

## Architecture
```mermaid
flowchart LR
  D[Seeded synthetic records] --> G[Generator: pandas + hashlib]
  G --> C[CSV] & S[SQLite]
  C --> E[EDA / reports]
  S --> A[FastAPI + explainable rules]
  Y[rules.yaml] --> A
  A --> U[React + TypeScript dashboard]
  A --> M[Simulation metrics + audit]
```

## Risk and workflow policy
| Level | Score | Action |
|---|---:|---|
| Low | 0–29 | Auto-allow and log |
| Medium | 30–59 | Allow with warning / manager notice |
| High | 60–84 | Quarantine / security approval |
| Critical | 85–100 | Block / incident ticket |

See [workflow diagrams](docs/workflow.md), [risk assessment](docs/risk_assessment.md), [evaluation](reports/evaluation.md), [academic report](docs/final_report.md), and [presentation notes](docs/presentation_outline.md).

## API overview
`GET /api/stats` · `GET /api/logs` · `GET /api/logs/export.csv` · `GET /api/logs/{id}` · `POST /api/analyze` · `GET /api/quarantine` · `POST /api/quarantine/{id}/approve` · `POST /api/quarantine/{id}/reject` · `GET/PUT /api/rules` · `POST /api/simulate` · `GET /api/audit` · `GET /api/insights`.

## Repository structure
```text
backend/       FastAPI app, rules, generator, tests, Dockerfile
frontend/      React + TypeScript + Vite dashboard
 data/         Synthetic CSV and SQLite seed database
 docs/          Workflow, risk assessment, report, presentation
 reports/       Evaluation methodology and endpoint metrics
.github/       CI workflow
Makefile       Setup, data, test, lint, dev, docker-up
```

## Quality checks
```bash
make test
make lint
cd frontend && npm run build
```
Tests cover scoring rules, API validation, logs, CSV export, review actions, policy validation, and simulation. Frontend checks include Vitest and a Playwright end-to-end journey across all six pages, with automated screenshots saved under `docs/screenshots/`. Run `make test` to execute backend tests, frontend tests, and the browser smoke flow; Playwright starts the API and Vite server automatically.

## Assumptions
- “Malicious” and “risky” labels are synthetic ground truth for coursework, not validated threat intelligence.
- High/Critical are treated as positive detections in evaluation; both Risky and Malicious labels count as positive.
- Known-bad hash status overrides the computed score and blocks the item.
- The sample high-risk case is represented via synthetic metadata, never by file contents.
- Domain age, reputation, and unusual volume are generator-supplied signals, not live lookups.
- Review turnaround is a deterministic 1–4 hour estimate based on risk score; it is illustrative, not calibrated to real response data.
- Reviewer identity is a demo actor, not authenticated authorization.

## Limitations and future work
The seven-day activity line and all EDA are derived from seeded synthetic records. Domain lookalike detection is a small heuristic. Review-time estimates are deterministic 1–4 hour policy simulations, not measured SLAs. No actual scanning, URL retrieval, content inspection, identity provider, notification connector, or immutable audit store is implemented. For production, add RBAC, signed/versioned policies, secure external reputation sources, rigorous data validation, immutable audit storage, and isolated content-analysis services.

## GitHub portfolio publication
Initialize and publish to the student's own repository, then append the repository URL in the assignment row. Never commit personal/student contact details, real file samples, credentials, or production logs. Suggested milestones: `feat: add synthetic dataset and explainable risk engine`, `feat: add FastAPI workflow endpoints`, `feat: build FileGuard security dashboard`, `test: cover risk rules and API`, `docs: add workflow and evaluation reports`.
