# Backup and recovery

What the lab needs to survive a disk loss or a broken component, how it is backed up, and how each part is recovered.
Tooling: [scripts/backup_lab.py](../scripts/backup_lab.py). Results of the restore test are in
[reports/end-to-end-validation.md](../reports/end-to-end-validation.md).

## 1. What must be backed up, and what is rebuilt from code

| Data | Where | Recovery approach | Backed up by `backup_lab.py` |
|---|---|---|---|
| Code, rules, playbooks, dashboards, monitors (definitions), IaC | Git (GitHub remote) | `git clone` | no (Git is the backup) |
| Secrets: every password, key and token | `.env` (git-ignored) | restore the file | **yes** |
| SIEM certificates and private keys (deployment CA) | `config/siem/.runtime/` | restore the folder; or `siem.py prepare` issues new ones, and the agents then re-enroll | **yes** |
| Terraform state (k8s-baseline, k8s-workloads, lab) | `infra/terraform/envs/*/terraform.tfstate` | restore; without it Terraform must import the existing objects | **yes** |
| SOAR cases, approvals and hash-chained audit log | Docker volume `soar_data` | restore `soar.db` and `audit.jsonl` | **yes** (consistent SQLite online copy) |
| Alert monitors as deployed | indexer `.opendistro-alerting-config` | `python scripts/alerts.py deploy` from `config/alerts/monitors.json`; the export is a cross-check | **yes** (export) |
| Alert indices (`wazuh-alerts-*`, 7-day ISM retention) | Docker volume `wazuh-indexer-data` | **not backed up**: no snapshot repository is configured on this single-node lab | no (limitation, section 5) |
| VM disks (vm-web, vm-k3s, vm-bastion) | `C:\pfa-lab\vms` | rebuilt by Terraform (`envs/lab`) and Ansible; the lab data is synthetic | no |
| Kubernetes workloads and MinIO data | vm-k3s | rebuilt by Terraform (`envs/k8s-baseline`, `envs/k8s-workloads`); MinIO holds synthetic objects only | no |
| Docker images | registry | pinned by digest, pulled again | no |

## 2. Taking a backup

```
python scripts/backup_lab.py backup      # -> C:\pfa-lab\backups\<utc>\  + MANIFEST.json (SHA-256 of every file)
python scripts/backup_lab.py verify      # checks the manifest and restores the SOAR store in a throwaway container
```

- **Storage:** the backup folder is outside the repository and restricted to the owner, SYSTEM and Administrators,
  because it contains every lab secret.
- **Second copy:** for real protection against loss of this disk, copy the newest backup to an encrypted removable
  medium. That copy is a manual step.
- **When:** before any rebuild, before rotating secrets, and at the end of each working session.

## 3. Restore procedures

| Scenario | Steps |
|---|---|
| Lost `.env` | copy `.env` from the newest backup to the repository root; restrict it to your account (`icacls .env /inheritance:r /grant:r "%USERDOMAIN%\%USERNAME%:F"`). Without a backup: `init_env.py --force` issues new secrets, then apply them as in the runbook, section 5 |
| Lost SIEM certificates | copy `siem-runtime\` back to `config/siem/.runtime/`, then `siem.py up` and `bootstrap`. Without a backup: `siem.py prepare` issues a new CA; the agents must then be re-enrolled (Ansible `siem_agents.yml`) |
| Lost Terraform state | copy `terraform\<env>.tfstate` back. Without a backup: `terraform import` of each object, or destroy and recreate the lab (needs your explicit approval) |
| SOAR store damaged | `docker compose stop pfa-soar`; copy `soar.db` and `audit.jsonl` into the `soar_data` volume (a `docker run` with the volume and the backup mounted); start it; `soarctl.py audit` must report the chain intact |
| Indexer data lost | `siem.py up` and `bootstrap` recreate the indices, templates, ISM policies, users and monitors; alerts from before the loss are gone (section 5) |
| Whole laptop lost | new host with Hyper-V and Docker Desktop (docs/prerequisites.md): `git clone`, restore the backup (`.env`, certificates, Terraform state), then Terraform `envs/lab`, Ansible, Terraform `envs/k8s-*`, `siem.py up`/`bootstrap`, `alerts.py deploy`, and restore the SOAR store |

## 4. Tested on 2026-12-22

| Test | Result |
|---|---|
| `backup` while the SIEM and the SOAR were running | 21 files, owner-only ACL on `C:\pfa-lab\backups` |
| `verify`: every file matches its SHA-256 in the manifest | PASS |
| SOAR store restored into a throwaway container (no network, backup mounted read-only): case count and audit hash chain | PASS: 19 cases (live: 19), 241 audit records, chain intact |
| `.env` restorable | PASS (keys present; values never printed) |

## 5. Gaps (also in known-limitations.md)

- **No alert-index snapshots.** Adding a snapshot repository needs `path.repo` in `opensearch.yml`, a volume and an
  indexer restart, plus disk the host does not have. The alerts that matter are reported in the repository
  (`reports/`), and the raw evidence files in `reports/raw/` are git-ignored, so they live only on this disk unless
  copied.
- **The backup sits on the same disk as the lab** until it is copied off by hand.
- **Recovery times were not measured** for a full rebuild (Terraform plus Ansible plus SIEM bootstrap): estimated at
  1-2 hours from the sprint logs, not timed.
