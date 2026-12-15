# playbooks/

Incident-response playbooks (deliverable DEL-07: at least 3). Each playbook is documentation (NIST SP 800-61 phases) **and** an executable n8n workflow.

| ID | Playbook | Triggers | Containment | Folder (planned) |
|---|---|---|---|---|
| PB-01 | Compromised access key | DET-12, 13, 14, 15 (+ A2, A6) | Disable MinIO user/service account; revert bucket policy | `PB-01-compromised-key/` |
| PB-02 | SSH brute force → login | DET-01, 02, 18 | Wazuh active response `firewall-drop`; lock account | `PB-02-ssh-bruteforce/` |
| PB-03 | Malicious container | DET-06, 09, 10, 11 | Deny-all NetworkPolicy + scale to 0 (evidence first) | `PB-03-malicious-container/` |
| PB-04 *(optional)* | Logging tampering | DET-16, 21, A1 | Re-apply monitoring manifests; re-enable trail | `PB-04-logging-tampering/` |

## Per-playbook layout
```
PB-0x-name/README.md        NIST SP 800-61 phases, decision points, roles, rollback
PB-0x-name/workflow.json    n8n export (credentials are references only; never export credential values)
PB-0x-name/actions/         containment/rollback scripts called by n8n
```

## Safety rails (architecture §8.2, SC-62..66)
Containment allow-list · `CONTAINMENT_ENABLED` kill-switch (default `false`) · alert re-verification before acting · evidence capture first · one action per target per 10 min. Tests live in `tests/playbooks/`.
