# reports/

Curated, reviewable outputs and deliverables.

| Content | Deliverable |
|---|---|
| `attack-test-report.md`: scenario / technique / alert / MTTD / FP tables | DEL-06 |
| `attack-navigator-layer.json`: ATT&CK coverage layer | PH3-07 |
| `cspm/`: sanitised Prowler / kube-bench summaries | PH3-06 |
| `final/`: final report, slides, demo-video link | DEL-08 |

`reports/raw/` is for raw tool output (alert exports, scan JSON, captures). It is **git-ignored** and rejected by `scripts/validate.py`: raw exports can contain tokens, IPs and log content. Commit only summaries you have reviewed.
