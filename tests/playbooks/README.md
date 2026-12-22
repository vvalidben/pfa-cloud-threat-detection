# tests/playbooks/

Tests of the SOAR and its three playbooks (Sprint 11, [docs/playbook-operations.md](../../docs/playbook-operations.md) section 6).

| File | What |
|---|---|
| [test_playbooks.py](test_playbooks.py) | offline, with **synthetic alerts** ([fixtures/alerts.json](fixtures/alerts.json), derived from real lab alerts) and fake connectors: playbooks end to end, approval gate, expiry, kill switch, rate limit, forged alert, allow-lists, errors, audit chain, least privilege |
| [run_live.py](run_live.py) | live, against the running SOAR and the lab: one authorized scenario per playbook, approval read from the analyst e-mail, independent containment and rollback checks, cleanup. Results: `reports/playbook-test-results.csv` |
