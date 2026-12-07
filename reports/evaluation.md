# FileGuard synthetic evaluation

The backend's `POST /api/simulate` evaluates every generated record using the current rule policy. The API result contains precision, recall, F1, false-positive rate, false-negative rate, and a TN/FP/FN/TP confusion matrix. Classification treats High/Critical as a positive alert and both risky/malicious ground-truth labels as positive.

Dataset size: 10,000; generator seed: 20261207; nominal labels: 80% benign, 15% risky, 5% malicious. Data is reproducible. Run `make data`, then start the API and use the Rule Tuner's Simulate action or `curl -X POST http://localhost:8000/api/simulate`.

## Interpretation and limitations
Metrics are deliberately scoped to synthetic labels and metadata. They are not estimates of operational malware detection. The generator correlates labels and features imperfectly to illustrate false positives and misses. Turnaround-time simulation estimates one to four review hours from the rule score; it is deterministic and illustrative, not statistically calibrated or measured. Comparing a baseline with tuned rules requires recording both API responses; never optimize solely for a single synthetic split.
