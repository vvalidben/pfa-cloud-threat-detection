# Operations runbook

Day-to-day operation of the PFA lab and its security monitoring platform. For a single page per task, follow the
section; the deeper references are linked.

| Component | Where | Health check |
|---|---|---|
| Lab VMs: vm-web 10.10.10.20, vm-k3s 10.10.10.30 (vm-bastion powered off) | Hyper-V, switch `pfa-lab` | `ssh -i ~/.ssh/pfa_lab_ed25519 ops@10.10.10.20 true` |
| SIEM: Wazuh manager, indexer, dashboard | Docker Compose `config/siem/` | `python scripts/siem.py health` |
| Notifications | Mailpit, `http://127.0.0.1:8025` | the inbox loads |
| SOAR | container `pfa-soar`, API `http://127.0.0.1:8090` | `curl -s http://127.0.0.1:8090/health` |
| Dashboard | `https://127.0.0.1:8443` | login page |

## 1. Start the lab

1. Close memory-heavy applications: the 16 GB host runs two VMs, the SIEM and the workloads.
2. From a normal (non-elevated) PowerShell in the repository, run `.\infra\host\Start-PfaLab.ps1 -Vms vm-k3s,vm-web`.
   Accept the UAC prompt: starting Hyper-V VMs needs Administrator rights. The script then starts Docker Desktop.
3. Run `python scripts/siem.py up`, then `python scripts/siem.py bootstrap`. Bootstrap is idempotent: it syncs
   configuration and rules, runs a ruleset pre-flight (`wazuh-analysisd -t`), provisions the service identities and
   prints each result.
4. Check health: `python scripts/siem.py health`, `curl -s http://127.0.0.1:8090/health`, and
   `python playbooks/soarctl.py cases`.
5. Optional, for a single view of everything: `python scripts/soc_console.py`, then open http://127.0.0.1:8099.
   The SOC console shows:
   - the SIEM containers, indexer and agents;
   - the freshness of every log source;
   - the latest medium and high alerts;
   - the SOAR cases, the kill switch and the audit chain;
   - the latest notification e-mails;
   - the results in `reports/*.csv`.

   It is read-only and listens on 127.0.0.1 only. It refreshes every 30 s.

## 2. Stop the lab

`python scripts/siem.py down` stops the SIEM; then shut the VMs down (`Stop-VM`, elevated) or shut Windows down.
Hyper-V saves the VMs.

**The lab VMs stop by themselves if the host disk fills up.** Keep at least 25 GB free on C: (section 7).

## 3. Daily checks

| Check | How | Expected |
|---|---|---|
| Agents | dashboard, *SIEM health*; or the Wazuh API `/agents` | vm-web and vm-k3s active (vm-bastion off by design) |
| Sources flowing | `python scripts/siem.py health`; monitor *Ingestion stalled on vm-k3s* silent | an event from every source in the last 24 h |
| Detection regression | `python scripts/test_detections.py logtest` (about 3 min) | every case passes |
| SOAR | `soarctl.py cases`, `soarctl.py audit` | no case stuck in `awaiting-approval` or `needs-attention`; audit chain intact |
| Disk | `(Get-PSDrive C).Free` | at least 25 GB |

## 4. Handling an incident (analyst)

1. Read the SOAR e-mail in Mailpit: case, enrichment, investigation and proposed action.
2. Look at the evidence: `python playbooks/soarctl.py show <case>`, and the original alert in the dashboard (*Threat
   detection* dashboard, or Discover with `id:<alert id>`).
3. Decide:
   - **approve:** `soarctl.py approve <action> --token <e-mail> --analyst <name> --reason "..."`;
   - **reject:** `soarctl.py reject ...`;
   - **no decision within 60 minutes:** the request expires.
4. After an approved action, check the "action executed" e-mail. If the result is not verified, the case is
   `needs-attention`.
5. To undo, run `soarctl.py rollback <action> --token <rollback token> ...`.
6. Close the case: `soarctl.py close <case> --analyst <name> --reason "<lessons learned / expected activity>"`.

Automated actions are **off** by default (kill switch). They are turned on by the administrator with
`soarctl.py actions on --analyst <name>`, which needs `SOAR_ADMIN_TOKEN` from `.env`. Process:
[incident-response-process.md](incident-response-process.md); details: [playbook-operations.md](playbook-operations.md).

## 5. Rotating a credential

1. Edit the value in `.env`. To regenerate every secret, use `python scripts/init_env.py --force`; this rotates
   everything, so plan it. Never commit `.env`.
2. Apply the change:

| Secret | Apply with |
|---|---|
| SIEM passwords (`WAZUH_*`, `SOAR_INDEXER_PASSWORD`, `SOAR_WAZUH_API_PASSWORD`) | `python scripts/siem.py bootstrap`, then `docker compose ... up -d pfa-soar` (the container reads its secrets at start) |
| MinIO keys (`MINIO_*`) | `. scripts/Import-DotEnv.ps1 -TerraformVars`, then a Terraform plan and apply in `infra/terraform/envs/k8s-workloads` |
| `ABUSEIPDB_API_KEY` | `python scripts/siem.py bootstrap` (the key goes to the manager through stdin) |
| `SOAR_ADMIN_TOKEN` | `docker compose ... up -d pfa-soar` |
| SSH keys, kubeconfig | regenerate on the VM; keep the files private to your account |

## 6. Common faults

| Symptom | Cause | Fix |
|---|---|---|
| A VM is not reachable after a host restart | Hyper-V stopped it (often a full host disk) | free disk space, then start the VMs (section 1) |
| `bootstrap` prints `ruleset/configuration test FAILED` | a rule error; nothing was reloaded, and the manager keeps the previous rules | fix the rule (`python scripts/validate.py` names typical errors), run again |
| No alerts in the dashboard, agents active | indexer down or full | `docker compose ps`; disk; `docker logs` of the indexer |
| An agent is `disconnected` | VM off, or the agent stopped | start the VM, or run `sudo systemctl start wazuh-agent`; DET-21 alerts on agent stops |
| SOAR `poll_failed` in the audit log | the SIEM is restarting | none needed: the SOAR resumes from its checkpoint |
| A notification never arrived | Mailpit was down | none needed: the SOAR outbox retries (backoff up to 15 min); check `soarctl.py show` |
| A host stays isolated | the rollback was not run | `soarctl.py rollback`; on the VM, `sudo /var/ossec/active-response/bin/pfa-isolate --release-local operator`; or wait for the auto-release (1 h) |
| The Docker disk grew a lot | rewritten blocks are never returned to Windows | `fstrim` in the Docker VM, then `wsl --shutdown`, then an elevated `Optimize-VHD -Mode Full` on `docker_data.vhdx` |

## 7. Capacity

| Resource | Budget | Watch |
|---|---|---|
| Host RAM 16 GB | VMs 3.5 GB, SIEM about 3.5 GB, Windows, the rest | close other applications before starting |
| Host disk | at least 25 GB free | the Docker vhdx (section 6); daily indices (7-day ISM retention) |
| AbuseIPDB | 1 000 checks/day (free plan); 900 locally | `threat-intel` budget table (the TI document, section 7) |
| Vulnerability detection | disabled on this host (feed rewrite outgrows the disk) | [siem-deployment.md](siem-deployment.md) defect 13 |

## 8. Tests to run after a change

| Change | Run |
|---|---|
| Rules, decoders | `python scripts/validate.py`; `python scripts/test_detections.py logtest`; `siem.py bootstrap` |
| SOAR, playbooks | `pytest tests/playbooks`; `python tests/playbooks/run_live.py` |
| Pipeline, configuration | `python tests/integration/e2e.py integrations`; `... chains` |
| Before a demo | `python tests/integration/e2e.py chains` (about 30 min: the monitor throttle spaces the chains) |
