# tests/integration/

End-to-end tests of the running lab (Sprint 12). They need the lab (VMs, k3s, SIEM, SOAR, Mailpit) and run from
the Windows host; they are not pytest tests and are not run in CI, which has no lab.

```
python tests/integration/e2e.py chains          # C1-C3: cloud event -> collection -> SIEM -> detection -> e-mail -> case -> approval -> response (~30 min)
python tests/integration/e2e.py integrations    # I1-I8: each integration on its own, with a real event per source
python tests/integration/e2e.py faults [--only F3a,F5]   # F1-F7: failure modes (missing source, SIEM down, collector down, duplicates, mail down, TI down, response failure)
python tests/integration/e2e.py review          # IAM, network exposure, secrets, logging/retention, cost (read-only checks)
python tests/integration/e2e.py report          # rebuilds reports/end-to-end-results.csv from the raw evidence
```

| File | Content |
|---|---|
| `e2e.py` | harness, the three chains, the integration checks, CSV report |
| `faults_and_review.py` | fault injection (each fault is reverted in a `finally`) and the review entry point |
| `review_checks.py` | the read-only security review checks |

Rules the harness enforces:

- **Run one mode at a time.** Concurrent runs share WSL, the SOAR kill switch and the alert throttle, and they
  interfere (see reports/end-to-end-validation.md).
- The SOAR kill switch is turned on only for the response stages and is always turned **off** at the end.
- Attacks run from WSL (10.10.10.1) against allow-listed lab targets only (RoE).
- Each stage is checked in the system that owns it (raw file on the VM, indexer, Mailpit, SOAR audit); a stage that
  cannot be observed is reported `NOT VERIFIED`, never `PASS`.
- Evidence goes to `reports/raw/e2e-<mode>-<utc>.json` (git-ignored); the CSV keeps the latest result per test and stage.
