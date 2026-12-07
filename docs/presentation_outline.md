# Presentation outline — 11 slides

1. **Title: FileGuard** — Suspicious File Distribution Prevention. *Speaker:* Introduce the defensive scope and synthetic-only rule.
2. **Why downloads need governance** — Multiple channels, weak provenance, false certainty. *Speaker:* Explain why one signal is insufficient.
3. **Project objectives** — Analyze source, hash, approval and build an auditable workflow. *Speaker:* Connect objectives to assignment outcomes.
4. **Safety and scope** — No real malware, downloads, or execution; `.test` and example domains. *Speaker:* State ethical boundaries.
5. **Synthetic dataset** — 10,000 reproducible records, 80/15/5 labels and deliberate edge cases. *Speaker:* Describe seed and fields.
6. **Explainable risk engine** — Weighted rules, levels, known-bad override, reason list. *Speaker:* Walk through a filename + missing approval example.
7. **Three-layer workflow** — Source → SHA-256 → approval. *Speaker:* Contrast unknown vs known-bad hash.
8. **FileGuard product demo** — Overview KPIs, logs drawer, quarantine, workflow visualizer. *Speaker:* Show threat triage path.
9. **Evaluation and EDA** — Confusion matrix, precision/recall, source and approval insights. *Speaker:* Qualify results as synthetic-only.
10. **Limitations and future work** — Heuristic domain checks, no content scanning, auth/immutable audit enhancements. *Speaker:* Avoid overstating protection.
11. **Conclusion** — Layered, explainable, reproducible file governance. *Speaker:* Summarize takeaways and invite questions.

## Three-minute live demo script
**0:00–0:25** Open Overview. Point to download count, risk mix, flagged events and source/domain summaries. Explain the data is generated, not live telemetry.

**0:25–1:00** Open Logs Explorer and select a high-risk event. Show the detail drawer, SHA-256, evidence reasons, and source/signature/approval metadata. Copying the digest copies only a synthetic value.

**1:00–1:35** Open Workflow Visualizer and run the sample. Narrate provenance, hash lookup, approval policy and quarantine outcome. State explicitly that the system never opens or executes file content.

**1:35–2:10** Open Quarantine Queue. Approve or reject one synthetic item and explain that actor/time/reason are written to the local audit table.

**2:10–2:45** Open Rule Tuner and run simulation. Read precision, recall, F1 and the confusion matrix; explain that these reflect the fixed synthetic ground truth only.

**2:45–3:00** Close with Reports & Insights and future improvements: real identity controls, versioned policies, and validated enterprise feeds.
