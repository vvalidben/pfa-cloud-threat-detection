# playbooks/

Incident-response playbooks (DEL-07) and the lightweight SOAR that runs them (Sprint 11, DEC-019).
Process: [docs/incident-response-process.md](../docs/incident-response-process.md). Operations, tests and results:
[docs/playbook-operations.md](../docs/playbook-operations.md).

| ID | Playbook | Triggers | Response (after explicit approval only) | Code |
|---|---|---|---|---|
| PB-01 | Suspicious IAM activity | DET-15 | disable a lab MinIO identity | [pb01_suspicious_iam.py](pb01_suspicious_iam.py) |
| PB-02 | Public cloud storage exposure | DET-12 | remove the public statements of a lab bucket policy | [pb02_storage_exposure.py](pb02_storage_exposure.py) |
| PB-03 | Suspected compromised virtual machine | DET-23, DET-03 (Linux), DET-21 (host) | isolate the lab VM with the active response [actions/pfa-isolate.sh](actions/pfa-isolate.sh) | [pb03_compromised_vm.py](pb03_compromised_vm.py) |

- [soar/](soar/): engine (intake, cases, approvals, actions, rollback, audit) and connectors; runs as `pfa-soar` in
  `config/siem/docker-compose.yml`.
- [soarctl.py](soarctl.py): analyst command line (cases, approve, reject, rollback, close, kill switch, audit check).
- Settings, allow-lists and least-privilege definitions: [config/case-management/](../config/case-management/).
