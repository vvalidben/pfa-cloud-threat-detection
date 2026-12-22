# Security review (Sprint 12)

Review of the running platform on 2026-12-22, from live evidence collected by `python tests/integration/e2e.py review`
and from the Sprint 12 fault tests. Every row cites what was observed. Raw evidence: `reports/raw/e2e-review-*.json`
and `e2e-faults-*.json` (git-ignored); summary: [reports/end-to-end-results.csv](../reports/end-to-end-results.csv).

## 1. Findings and fixes

| # | Severity | Finding | Evidence | Status |
|---|---|---|---|---|
| SR-1 | **Critical** | Every local account could **read** `.env` (all secrets), the Terraform state (secrets in clear) and `config/siem/.runtime` (the deployment CA's private key, the admin key). Every authenticated user could **modify** the repository, including the detection rules and the compose file the SIEM mounts. The repository at `C:\pfa 5ciir` inherited `C:\`'s permissions | `Get-Acl`: `BUILTIN\Users: ReadAndExecute`, `Authenticated Users: Modify` on all four paths | **Fixed**: secret paths restricted to the owner, SYSTEM and Administrators (inheritance removed); the repository is read-only for other users; the two Administrator-owned lab state files were fixed in an elevated step. Verified by the review check and by Docker still mounting the certificates. Rollback: `icacls /restore` of the saved ACL file |
| SR-2 | **High** | Events written while a Wazuh agent was stopped were **lost**: on restart the agent skipped to the end of each file. An attacker who stops the agent, acts and restarts it leaves no trace except the stop alert | F3a: 0 of 3 events written during a 30 s stop were indexed | **Fixed**: `<only-future-events>no</only-future-events>` on every file in the three agent groups, so a restart resumes from the offset saved in `file_status.json`. F3a after the fix: **3 of 3** |
| SR-3 | **High** | When the SMTP server was down, SOAR notifications were **lost** (recorded, never retried): the analyst never received the approval token | code review of Sprint 11; F5 test | **Fixed**: a notification outbox retried by the poller (1 to 15 min backoff). Tokens are issued only at delivery, so no usable token is stored. F5 after the fix: case opened, failure queued, **delivered on the next attempt** |
| SR-4 | Medium | A silent source was noticed only for vm-k3s; a dead vm-web or a dead Fluent Bit (vm-k3s keeps sending auth and syslog) went unnoticed | `monitors.json` had one silence monitor; measured baselines: vm-web about 2 650 indexed events per 15 min, the MinIO pipeline 30-40 | **Fixed**: monitors *Ingestion stalled on vm-web* and *Cloud log pipeline silent (MinIO audit via Fluent Bit)*. F1b: Fluent Bit stopped, monitor e-mail **1 173 s** later (15-min window plus 5-min schedule) |
| SR-5 | Medium | Bucket creation (`PutBucket`) was collected but **never indexed** (no rule above level 0): a cloud resource change invisible to analysts | raw file 10 `PutBucket` records, index 0 | **Fixed**: added to the MinIO configuration-change visibility rule 100142 |
| SR-6 | Medium | MinIO kept undelivered audit events only in memory: a MinIO restart during a collector outage would lose them | `mc admin config get audit_webhook`: `queue_dir=` empty | **Fixed**: `queue_dir=/audit-queue` (`emptyDir`, 256 Mi), unlimited retries (Terraform; MinIO rolled out) |
| SR-7 | Medium | Fluent Bit runs with no security context (root, no seccomp profile, all capabilities); the `monitoring` namespace enforces `privileged` (Falco needs it) and only *warns* at `restricted` | DaemonSet `securityContext: {}`; Pod Security warning on every change | **Open** (recommendation): set `seccompProfile: RuntimeDefault`, drop capabilities except those needed, `allowPrivilegeEscalation: false` in the Helm values; not changed during validation to avoid destabilising the log pipeline |
| SR-8 | Low | The built-in Wazuh API users `wazuh` and `wazuh-wui` hold the `administrator` role | API `/security/users` | **Accepted**: both have non-default passwords (the default `wazuh:wazuh` and `wazuh-wui:wazuh-wui` are refused with 401); the SOAR uses its own least-privilege user |
| SR-9 | Low | `ops` has passwordless sudo on the lab VMs | `sudo -l -U ops`: `NOPASSWD: ALL` | **Accepted**: needed by Ansible and the tests; SSH is key-only and only from 10.10.10.1 (ufw) |
| SR-10 | Low | Deployment certificates are valid for 10 years (until 2036-12-13) and have never been rotated | `openssl x509 -enddate` | **Open** (recommendation): 1-year certificates and a rotation procedure |
| SR-11 | Low | The indexer's HTTP layer accepts only TLS 1.2 | `opensearch.yml` `enabled_protocols: TLSv1.2` | **Decision for the owner** (affects the dashboard and Filebeat) |
| SR-12 | Low | Expected-activity rules trust the `soar-responder` key; the SOAR audit log is not shipped to the SIEM | Sprint 11 design | **Open** (known-limitations L17, L18) |

## 2. IAM (task 10)

| Identity | Privilege (observed) | Assessment |
|---|---|---|
| Indexer `admin` | full | needed by bootstrap; strong generated password; default `admin:admin` refused (401) |
| Indexer `kibanaserver`, `pfa-viewer`, `pfa-ingest`, `pfa-soar` | dashboard server, read-only analyst, alert writer, alert reader | least privilege per role; no user mapping to `all_access` or `security_manager` |
| Wazuh API `wazuh`, `wazuh-wui` | administrator | SR-8 |
| Wazuh API `pfa-soar` | role `pfa_soar` only: read agents and inventory, active response on 002/003 | least privilege (verified: the policy lists only those resources) |
| MinIO root `minio-admin` | full | used only by Terraform Jobs and the tests |
| MinIO `shop-api` | `PutObject`/`GetObject` on `shop-invoices/*` | least privilege |
| MinIO `soar-responder` | bucket-policy repair on the lab buckets, user status | least privilege (verified live in Sprint 11: everything else 403) |
| Kubernetes | no non-system subject bound to `cluster-admin`; ServiceAccount bindings: `logging-probe` (one ConfigMap), `soar-responder` (containment in shop/ci) | least privilege; the admin kubeconfig is k3s's own client certificate (`system:masters`) |
| Linux (vm-web) | `ops` (sudo), `pfa-probe` (no sudo), `root` | SR-9 |
| AWS | not deployed: no credentials, no state | the Terraform module defines least-privilege roles for when it is |

## 3. Network exposure (task 11)

| Check | Observed | Assessment |
|---|---|---|
| SIEM ports published by Docker | 1514/1515 on 10.10.10.1 (agents); 55000, 9200, 8443, 8025, 8090 on 127.0.0.1 | correct |
| **Host ports reachable from a lab VM** (TCP probe from vm-web to 15 ports) | only **1514, 1515** | SMB, RPC, RDP, WinRM and the local SIEM ports are blocked from the lab |
| Host services on all interfaces | Windows defaults (135, 445, 2179 Hyper-V, RPC ports) | not reachable from the lab (row above); not exposed by this project |
| VM firewalls | ufw active on vm-web and vm-k3s | correct |
| Kubernetes NodePorts | `storage/minio:30900`, `data/postgres:30432` (lab segment only) | intended lab targets (RoE) |
| Internet egress from a lab VM (run mode) | blocked | correct (SC-33) |

## 4. Secret management (task 12)

| Check | Observed |
|---|---|
| Secret files tracked by Git | none |
| `.env.example` | every secret is a placeholder (`CHANGE_ME`) |
| Local secret files | owner, SYSTEM and Administrators only (SR-1, fixed) |
| Well-known default passwords | refused for `admin`, `kibanaserver`, `wazuh`, `wazuh-wui` |
| Secrets in transit to services | environment variables (Compose), stdin (TI key, SOAR tests), Kubernetes Secrets (MinIO, PostgreSQL); never on a command line |
| Tokens of the SOAR | stored as SHA-256 only; issued at delivery (SR-3) |
| Certificates | private CA, valid until 2036 (SR-10) |
| Pre-commit and CI | gitleaks and the repository secret check on every commit |
| Backups | contain every secret: stored owner-only outside the repository (backup-and-recovery.md) |

## 5. Logging and retention (task 13)

| Store | Retention (observed) |
|---|---|
| Alert indices | ISM `pfa-retention-7d`; 6 daily indices on 2026-12-22 (oldest 2026-12-16); 6/6 managed |
| Manager `alerts.json` and archives | pruned after 7 days by bootstrap (76 MB) |
| k3s API audit log | `audit-log-maxage=7`, `maxbackup=5` |
| auditd (vm-web) | 5 files of 50 MB, rotated |
| journald (vm-web) | 77.6 MB |
| SOAR audit log and cases | kept (evidence); small (about 250 records per day of tests) |
| MinIO audit | file on vm-k3s, collected; queue for collector outages (SR-6) |

Retention matches the requirement (7 days, laptop disk). Longer retention needs index snapshots (known-limitations L23).

## 6. Cost (task 14)

| Item | Observed |
|---|---|
| AWS | **0**: the track is not deployed (no state files, no `~/.aws/credentials`); a budget alarm is defined in Terraform for when it is |
| AbuseIPDB | free plan; 1 check on 2026-12-22 and 4 on 2026-12-21 against a local budget of 900 per day |
| Software | open source or free tiers only (Wazuh, OpenSearch, MinIO, k3s, Falco, Fluent Bit, Suricata, Mailpit) |
| Local resources | 52 GB free on C:; Docker disk 98 GB (compaction in the runbook) |
