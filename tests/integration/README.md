# tests/integration/

End-to-end checks of the running pipeline, executed against the lab (not in CI, which has no lab):

| Test (planned) | Asserts |
|---|---|
| Source ingestion | Every log source LS-01..LS-17 has an event in the indexer within N minutes of a generated test event |
| Agent connectivity | 3 agents active; enrollment refused without the password (SC-50) |
| Network policy | Flow matrix of architecture §4.4: allowed flows succeed, denied flows (e.g. F11 attacker → host) fail |
| Run mode | No Internet egress from lab VMs (SC-33) |

Run with `pytest tests/integration -m lab` once the lab exists; these tests are skipped automatically when the lab is unreachable.
