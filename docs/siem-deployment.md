# SIEM deployment (Sprint 5)

Wazuh **4.14.11** single node (manager + indexer + dashboard) on Docker Desktop, as approved in DEC-002. It was deployed on 2026-12-16 and verified the same day: real events from every lab source were found in the SIEM (§9).

Related: [log-ingestion.md](log-ingestion.md) (collection pipeline, health, retention), [log-schema.md](log-schema.md) (fields and timestamps), [architecture.md](architecture.md) §4.4 and §6, DEC-016 in [decision-log.md](decision-log.md).

---

## 1. Sprint tasks → implementation

| # | Task | Implementation | Evidence |
|---|---|---|---|
| 1 | Install and configure the SIEM | `config/siem/docker-compose.yml` (hardened from the official wazuh-docker v4.14.11 single-node files), manager `wazuh/ossec.conf`, indexer `opensearch.yml`, dashboard `opensearch_dashboards.yml`; `scripts/siem.py prepare / up / bootstrap` | 3 containers running, cluster **green** |
| 2 | Authentication and administrative access | Every default password replaced from `.env`; demo users removed; read-only `pfa-viewer`; §4 | Default and demo credentials → 401; viewer write → 403 |
| 3 | Secure the SIEM interfaces | Loopback-only UI and APIs; agent ports on the lab address only, behind two firewalls; §3 | Port scan from the lab VM: only 1514/1515 reachable |
| 4 | TLS where supported | Private deployment CA; TLS on the indexer (HTTP + transport), dashboard, manager API, Filebeat → indexer; AES on the agent channel; §5 | Clients verify chain **and hostname**; TLS 1.1 and a wrong name are refused |
| 5 | Host monitoring agents | `infra/ansible/roles/wazuh_agent` + `siem_agents.yml`: offline install from a pinned, SHA-256-verified package; password enrollment; groups | 3 agents **active**, v4.14.11 |
| 6 | Cloud audit logs | Kubernetes API audit (the lab cloud's control-plane trail, LS-06) via the agent on vm-k3s; AWS CloudTrail / S3 access logs wodle prepared, **disabled** (AWS track not activated) | Probe's 200 and 403 calls found in the SIEM |
| 7 | Host security logs | auth/syslog, auditd, ufw blocks (all VMs), Suricata EVE (vm-web), FIM / SCA / inventory | Events found in the SIEM per source |
| 8 | Collection and forwarding | Agent groups with manager-pushed `agent.conf` (`config/agents/`); agent buffer; [log-ingestion.md](log-ingestion.md) | `merged.mg` pushed; groups per agent |
| 9 | Normalise timestamps and fields | UTC everywhere; ISO 8601; ECS-like naming and per-source mapping in [log-schema.md](log-schema.md); `pfa.source` / `cloud.*` labels | Alert and event time side by side in every alert |
| 10 | Retention | ISM policies (7 d alerts/monitoring/audit, 3 d archives); manager files pruned at 7 d; source-side retention from Sprint 4 | ISM explain shows the policy on every index |
| 11 | Ingestion health monitoring | Disconnection alerts (2 min), `scripts/siem.py health` (containers, cluster, agents, drops, per-source freshness) | Stopped agent → rule 506 in 13 s; silent agent → rule 504 in 166 s |
| 12 | Real cloud events searchable | `verify-cloud-logging.py --siem` | **VERIFIED: 31 PASS, 0 FAIL** |

---

## 2. Components and versions

| Component | Image / package | Memory (limit / measured) | Notes |
|---|---|---|---|
| Wazuh manager | `wazuh/wazuh-manager:4.14.11` | 1.5 GiB / 577 MiB (with vulnerability detection) | analysisd, remoted, authd, API, bundled Filebeat, vulnerability scanner |
| Wazuh indexer | `wazuh/wazuh-indexer:4.14.11` | 1.25 GiB limit | OpenSearch, heap **768 MiB** (2026-12-20, so the laptop also holds the workloads), single node |
| Wazuh dashboard | `wazuh/wazuh-dashboard:4.14.11` | 768 MiB / 189 MiB | OpenSearch Dashboards + Wazuh app |
| Certificate generator | `wazuh/wazuh-certs-generator:0.0.5` | run once | Private CA for one deployment |
| Wazuh agent | `wazuh-agent_4.14.11-1_amd64.deb` | — | SHA-256 `af1dd6e8…e8e89d` cross-checked against the Wazuh apt index; held at this version |

Total measured: **about 2.1 GiB** (2026-12-17: manager 577 MiB, indexer 1.28 GiB, dashboard 198 MiB), inside the 3.5 GB budget of architecture §9. Docker Desktop engine 29.7.2 (WSL 2 backend, WSL VM capped at 4 GB in `.wslconfig`).

**Disabled on purpose:**
- **Manager FIM, rootcheck and SCA:** the platform container is not a monitored asset.
- **Archives:** enabled only for attack campaigns (§6.2 of the architecture).
- **Email, cis-cat, osquery.**

---

## 3. Network exposure

| Interface | Bound to | Who can reach it | Enforced by |
|---|---|---|---|
| Agent events 1514/tcp, enrollment 1515/tcp | **10.10.10.1** (lab vNIC) | vm-bastion, vm-web, vm-k3s only | Windows Firewall group "PFA Lab" + **WSL Hyper-V firewall rule** `PFA-Lab-WSL-agents` (both scoped to .10/.20/.30); both are created by Terraform (`envs/lab`, DEC-016) |
| Dashboard 8443/tcp (HTTPS) | 127.0.0.1 | operator on the laptop | loopback binding |
| Indexer API 9200/tcp (HTTPS) | 127.0.0.1 | health/verification scripts | loopback binding |
| Manager API 55000/tcp (HTTPS) | 127.0.0.1 | operator, scripts; n8n later via the Docker network | loopback binding |
| Syslog 514/udp | — | nobody | not published (upstream default removed) |

**Verified from vm-bastion on 2026-12-16:**
- 1514 and 1515 are **open**;
- 9200, 8443 and 55000 are **closed**.

The attacker VM (.66) is off. It is outside both allow-lists, and the WSL VM's default inbound action is Block.

**Why a WSL rule is needed.** WSL runs in mirrored networking mode (needed by Ansible). Docker Desktop's listener for `10.10.10.1:1514` therefore lives inside the WSL VM, behind the Hyper-V firewall, which blocks inbound by default. The first connectivity test failed for this reason. It is recorded as DEC-016.

---

## 4. Authentication and administrative access

| Account | Plane | Privilege | Secret | Used by |
|---|---|---|---|---|
| `admin` | indexer | all_access (break-glass) | `WAZUH_INDEXER_PASSWORD` | bootstrap only |
| `pfa-ingest` | indexer | role `pfa_ingest_writer`: write/create on `wazuh-alerts/archives-*`, manage `wazuh-states-*`, template + ingest pipeline, cluster monitor; **no security API, no other index** | `WAZUH_INGEST_PASSWORD` | manager: bundled Filebeat + indexer connector (R25, 2026-12-17) |
| `kibanaserver` | indexer | dashboard service | `WAZUH_DASHBOARD_PASSWORD` | dashboard |
| `pfa-viewer` | indexer | `readall_and_monitor` + `kibanauser`: read alerts and cluster health, log in to the dashboard; **no write, no security API** | `WAZUH_VIEWER_PASSWORD` | analysts, `siem.py health`, the verifier |
| `wazuh-wui` | manager API | administrator | `WAZUH_API_PASSWORD` | dashboard app, `siem.py` |
| agent enrollment | authd | registers agents | `WAZUH_ENROLLMENT_PASSWORD` | Ansible role (read from the controller's environment) |
| per-agent keys | remoted | one key per agent | generated by authd | agents |

- **Passwords.** They live only in `.env` (git-ignored, generated by `scripts/init_env.py`). `init_env.py` now guarantees the Wazuh API password policy: 8-64 characters, upper, lower, digit and symbol.
- **Indexer users.** They are rendered as **bcrypt** hashes into the git-ignored `config/siem/.runtime/internal_users.yml`. The image's demo users (`kibanaro`, `logstash`, `readall`, `snapshotrestore`) are not created.
- **Sessions.** Dashboard sessions expire after 15 minutes and use secure cookies.

**Tests run on 2026-12-16:**
- `admin/admin` → 401;
- `kibanaro/kibanaro` → 401;
- the upstream default API password → 401;
- no credentials → 401;
- `pfa-viewer` reading cluster health → 200;
- `pfa-viewer` creating an index → 403;
- `pfa-viewer` reading the security configuration → 403.

**Admin client certificate.** `admin.pem`, issued by the deployment CA, is the only identity allowed to change protected system indices. It is used inside the indexer container only.

---

## 5. TLS and encryption

| Link | Protection |
|---|---|
| Browser → dashboard | HTTPS, TLS 1.2/1.3, deployment CA |
| Dashboard → indexer | HTTPS, `verificationMode: full` (chain + hostname) |
| Filebeat (manager) → indexer | HTTPS, `ssl.verification_mode: full` |
| Indexer HTTP and transport | TLS 1.2, AEAD ciphers only (ECDHE + AES-GCM) |
| Scripts → indexer / manager API | HTTPS, chain verified against the deployment CA **and** hostname (`wazuh.indexer`, `wazuh.manager`) sent as SNI (`scripts/siem.py`) |
| Manager API | serves the deployment-CA certificate (mounted), not its self-signed default |
| Agent ↔ manager | Wazuh protocol, AES with per-agent keys; enrollment over TLS with a password |

**PKI.** The private CA and the node certificates are generated per deployment into `config/siem/.runtime/certs/`, which is git-ignored (`*.pem` and `**/certs/` too). Each certificate carries its DNS name as a SAN.

**Tests:**
- a TLS 1.1 client → refused;
- connecting by IP without the service name → refused (hostname mismatch);
- `openssl verify` of every node certificate → OK.

---

## 6. Operations

```powershell
python scripts/init_env.py           # once: .env with generated secrets
pip install -r requirements-dev.txt  # bcrypt for the password hashes
python scripts/siem.py prepare       # .runtime/: CA + certificates, bcrypt hashes, authd.pass
python scripts/siem.py up            # docker compose up -d, then bootstrap (idempotent)
python scripts/siem.py health        # exit 0 PASS / 2 WARN / 1 FAIL
python scripts/siem.py down          # stop; volumes (data, agent keys) are kept

# whole session in the right order for the 16 GB laptop (VMs -> Docker -> SIEM; one UAC prompt)
powershell -File infra/host/Start-PfaLab.ps1 [-StopOtherContainers]
# real CloudTrail events (LS-15 replay), then check they are searchable
python -I scripts/replay-cloudtrail.py --limit 2000 --verify
```

`bootstrap` makes the deployment reproducible. It runs after every `up`:
- waits for the indexer and the manager API;
- applies the ISM policies and the index template `pfa-alerts-overrides` (field types that must not depend on which source arrives first, defect 10 in §8);
- sets single-node replica defaults;
- maps `pfa-viewer`;
- creates the agent groups;
- **syncs the mounted configuration into `/var/ossec`**, because the image copies it only when the container is created (a restart kept stale rules: defect 2 in §8);
- installs the detection rules (`detections/rules/wazuh/DET-xx.xml`, mounted at `/pfa-detections`) as `etc/rules/zz_pfa_det_DET-xx.xml`, and removes copies whose source is gone (Sprint 7; the name sets the load order, defect 12);
- reports each changed file; when only rules or decoders changed it **reloads the ruleset** (`PUT /manager/analysisd/reload`) instead of restarting the manager (Sprint 8, defect 13);
- fixes owners and modes;
- prunes old manager files;
- restarts the manager only when something changed.

Agents (from WSL, in mirrored networking mode, see [infra/ansible/README.md](../infra/ansible/README.md)):

```bash
WAZUH_ENROLLMENT_PASSWORD="$(grep '^WAZUH_ENROLLMENT_PASSWORD=' .env | cut -d= -f2-)"; export WAZUH_ENROLLMENT_PASSWORD
ansible-playbook -i infra/ansible/inventory/hosts.yml infra/ansible/siem_agents.yml
```

The lab stays in **run mode** (no Internet): the agent package is copied from `C:\pfa-lab\packages`.

---

## 7. Hardening compared with the upstream single-node files

| Upstream default | PFA deployment |
|---|---|
| 9200, 55000, 443 and 514/udp published on all interfaces | UI and APIs on 127.0.0.1; agents on 10.10.10.1; no 514 |
| `SecretPassword`, `kibanaserver`, `MyS3cr37P450r.*-` | Generated secrets from `.env`, bcrypt hashes |
| Demo users kibanaro, logstash, readall, snapshotrestore | Not created; dedicated read-only `pfa-viewer` |
| Enrollment without password | `use_password yes`; `authd.pass` 640 root:wazuh |
| Manager API self-signed certificate | Deployment-CA certificate, verified by name |
| Dashboard → indexer `verificationMode: certificate` | `full` |
| Disk watermarks disabled | Enabled (90/95/97 %) |
| No indexer audit log | `security-auditlog-*` (failed logins, privilege use), 7-day retention |
| No resource limits, unbounded container logs | `mem_limit` per container; json-file logs 3 × 10 MB |
| Filebeat writes with `admin` | Dedicated least-privilege writer `pfa-ingest` (R25) |
| Vulnerability detection, feed every 60 min | Off on this host since 2026-12-21 (defect 13); when on: feed every 12 h, manager limit 1.5 GiB |

---

## 8. Defects found during deployment (all fixed and re-verified)

| # | Symptom | Root cause | Fix |
|---|---|---|---|
| 1 | Agents could not reach 10.10.10.1:1514 | Docker's listener runs inside the WSL VM (mirrored mode), and the WSL Hyper-V firewall blocks inbound | Scoped Hyper-V firewall rule via Terraform (DEC-016, approved apply) |
| 2 | Edited rules not applied after a restart | The image copies `/wazuh-config-mount` only at container creation | `bootstrap` syncs every mounted file (compare, copy, owner/mode, restart if changed) |
| 3 | `remoted: Permission denied … merged.mg` | Group directories created root:root 755 | `bootstrap` hands them to `wazuh` (770) |
| 4 | Dashboard "duplicated mapping key" | The image appends its own host to a mounted `wazuh.yml` | No `wazuh.yml` mounted; the image builds it from environment variables |
| 5 | `Too many fields for JSON decoder` (985 events dropped in 1 minute) | Suricata `stats` records (453 fields) and large K8s audit events (560 fields) exceed the default limit of 256 | `analysisd.decoder_order_size=1024`; Suricata stats kept out of `eve.json` (they stay in `stats.log`); 0 errors since |
| 6 | Cluster yellow | Replica shards can never be allocated on one node | Cluster default replicas = 0, existing system indices fixed with the admin certificate |
| 7 | Refused-key canary not raised | Built-in rule 5722 (child of 5700) matched first | Canary re-parented under 5722 (found with `wazuh-logtest` on real lines before any agent ran) |
| 8 | Verifier: no packet sent, read as "blocked" | Random source port not bindable on Windows (in use / excluded range), error swallowed | Bind errors now raise and the verifier retries another port (unit-tested) |
| 9 | Re-running Sprint 4 roles failed offline | `apt update_cache` in run mode | Install only when the package is missing (`package_facts`) |
| 10 | Falco alerts missing from the index (2026-12-21), the manager had raised them | Dynamic mapping: MinIO audit `tags` (object) and Falco `tags` (strings) share `data.tags`; the first of the day fixes the type, Filebeat drops the other (HTTP 400 `mapper_parsing_exception`) | Fluent Bit renames MinIO's field to `minio_tags`; template `pfa-alerts-overrides` pins `data.tags` to keyword; the day's index reindexed. Details: [dashboard-guide.md §4](dashboard-guide.md#4-data-quality-work-done-for-the-dashboards-sprint-6) |
| 11 | Replayed public-bucket alert missing from the index (2026-12-21, Sprint 7 live test) | AWS writes a policy `Principal` as `"*"` or `{"AWS":"*"}`; the first of the day fixes the mapping, the other is rejected (HTTP 400) | `pfa-alerts-overrides` stores `data.aws.requestParameters.bucketPolicy` without indexing it; the day's index rebuilt (23 099 docs, Filebeat paused with SIGSTOP: `s6-svc -d` stops the whole container) |
| 12 | Detection rules for K8s and MinIO ignored at load ("Signature ID 100140 not found") | Wazuh sorts rule files by file name across all rule directories: `DET-xx.xml` loaded before `pfa_*.xml` | detections installed as `zz_pfa_det_DET-xx.xml` by `bootstrap` ([detection-engineering.md](detection-engineering.md) F2) |
| 13 | C: drive full (0 MB) on 2026-12-21; Docker engine hung | The vulnerability-detection feed failed its incremental update at every manager start (`Offset processing failed. Triggered a snapshot download.`) and rewrote its 15 GB RocksDB database (`/var/ossec/queue/vd/feed`). Each `bootstrap` sync restarted the manager even when only rules changed. The Docker vhdx does not return freed blocks: 55 GB (compacted 12-20) grew to 149 GB for ~50 GB of real data. The update also took 90 % CPU and 1 GB, so wazuh-logtest answered wrongly | `bootstrap` reloads the ruleset through `PUT /manager/analysisd/reload` when only rules changed and restarts only for configuration changes. Disk reclaimed: `fstrim` in the Docker VM (72.5 GiB) + `Optimize-VHD -Mode Full` (administrator): 149.3 to 46.1 GB, C: 0.26 to 104 GB free. The lab VMs, stopped by Hyper-V on the full disk, restarted. Vulnerability detection **disabled on this host**. Re-enable test (same day, 95 GB free): the feed update restarted at the manager start and grew the vhdx 47 to 98 GB in 11 min without finishing (feed 11 GB on disk, ext4 already discards online, the vhdx is not sparse so Windows never gets the blocks back); stopped at 44 GB free. Re-enable only with more than 150 GB free or a sparse Docker disk |
| 14 | Detection tests returned "no rule" at random | The manager API allows 300 requests per minute (`api.yaml max_request_per_minute`); above it every call answers HTTP 429 | `test_detections.py` paces logtest calls to 270 per minute, waits out a 429, and reports engine errors as ERROR, never as a detection result |
| 15 | Manager down 10 min (2026-12-21 22:48-22:58 UTC) | A new rule field `^(a\|b)$` without `type="pcre2"`: OS_Regex has no alternation inside a group, so analysisd refused the whole `pfa_ingestion_rules.xml` at the restart | Rule fixed; `bootstrap` now runs `wazuh-analysisd -t` before any reload or restart and stops on error; `validate.py` refuses the pattern (threat-intelligence.md TI-1) |
| 16 | Threat-intel integration silently disabled after the first deployment | `wazuh-integratord` checks integration files only at start, and it started before bootstrap installed the launcher | `bootstrap` restarts `wazuh-integratord` alone when it installs the launcher (threat-intelligence.md TI-2) |
| 17 | Events written while an agent was stopped never reached the SIEM (Sprint 12 fault F3a: 0 of 3) | By default logcollector starts reading every file at its end when the agent starts (`only-future-events` defaults to yes), so the offset saved in `file_status.json` is ignored | `<only-future-events>no</only-future-events>` on every `localfile` of the three agent groups: the agent resumes from the saved offset. F3a after the fix: 3 of 3 ([security-review.md](security-review.md) SR-2) |
| 18 | MinIO bucket creation collected but never indexed (Sprint 12 faults F1b, F3b) | `PutBucket` matched no rule above level 0, so the manager discarded it; it looked like a collector loss | added to the configuration-change visibility rule 100142 (SR-5); the fault tests now check the raw file on vm-k3s and the index as separate stages |

### Follow-up items done on 2026-12-17

| Item | Change | Verification |
|---|---|---|
| R25: manager wrote with `admin` | User `pfa-ingest` + role `config/siem/indexer/roles/pfa_ingest_writer.json`, applied by `bootstrap` through the security API | Filebeat authenticates as `pfa-ingest`, 0 permission errors; the 02:08 rule-502 alert was indexed after the switch; `pfa-ingest` gets 403 when creating another index, deleting an alerts index or reading the security configuration. A first version lacked `mappings/get` + reindex on `wazuh-states-*` (403 in the indexer connector): fixed, 0 connector errors since |
| Vulnerability detection | `<vulnerability-detection>` on, feed every 12 h, manager `mem_limit` 1.5 GiB | CVE database decompressed and scanner started in 3 min, peak 577 MiB; **12 892 findings** for vm-bastion/web/k3s (138 Critical, 3 453 High) in `wazuh-states-vulnerabilities-*`, computed from the inventories the agents had sent (verified before 2026-12-21; the module is now disabled, defect 13) |
| Real CloudTrail events (AWS track not activated) | Replay of the public flaws.cloud CloudTrail dataset (LS-15) through the built-in AWS rules: `scripts/replay-cloudtrail.py` | 2 000 records replayed → **96 alerts** (rules 80202, 80203, 80253) searchable: **VERIFIED** ([log-ingestion.md §2](log-ingestion.md#2-sources-and-collection)) |
| Laptop memory | `.wslconfig` `memory=4GB`; the user's other Docker projects (30 containers) set to `restart=no`; `infra/host/Start-PfaLab.ps1` starts VMs → Docker → SIEM in that order | SIEM started with only its 3 containers |

### Workload sources, deployed and verified on 2026-12-20

Verification run 13:32 UTC with `verify-cloud-logging.py --target local --siem --workloads`: **24 PASS**. The only NOT_VERIFIED was vm-bastion, kept off to fit the laptop's memory; its sources were verified on 2026-12-16. Every new source was found in the SIEM with this run's own marker:

| Source | Generated event | Found in SIEM after |
|---|---|---|
| LS-04 Nginx | `GET /pfa-verify-<run>` → 404 | 1 s |
| LS-07 Falco | terminal shell in shop-api (`script`-wrapped `kubectl exec -it` on vm-k3s) | 2 s |
| LS-09 shop-api | order with `User-Agent: pfa-verify-<run>` | 2 s |
| LS-10 MinIO audit | anonymous request on bucket `pfa-verify-<run>` → 403 | 3 s |
| LS-11 PostgreSQL | login of `pfa_verify_<run>` with a wrong password from a client pod → `FATAL` | 13 s (10 s of it is the probe's wait) |

Findings while deploying (all fixed in code):

| # | Symptom | Root cause | Fix |
|---|---|---|---|
| W1 | `minio-audit.json` never written although Fluent Bit counted the records | The http input tags records with the request path (`/minio` → `minio`), ignoring its `Tag` option; the output matched `minio.audit` | Output `Match minio*` |
| W2 | 65 Falco events in minutes from the platform itself | `wazuh-syscheckd` (FIM) reading `/etc/shadow`, `/etc/sudoers*`; Fluent Bit's kubernetes filter calling the API | Two narrow Falco exceptions (process name / image), chart `customRules`; real detections unchanged |
| W3 | A failed-login test inside `postgres-0` succeeded without a password | The image's initdb trusts 127.0.0.1 inside the pod (remote connections do require SCRAM) | Test from a client pod over the network; loopback trust recorded as R27 |
| W4 | A new pod was refused by PostgreSQL for a few seconds | k3s' network-policy controller admits a new pod IP after a short delay | The probe waits 10 s; shop-api (long-lived) was never affected |
| W5 | MinIO logged "connection refused" to Fluent Bit at boot | Start-up order after a host reboot; MinIO retries and delivered once Fluent Bit was up | None needed (audit records verified) |
| W6 | Falco "Terminal shell" never fired from the verifier | `kubectl exec -t` from a non-interactive session gets no TTY | Run under `script` on vm-k3s |

### Residual risks

| Risk | Why accepted | Mitigation / next step |
|---|---|---|
| Certificates valid 10 years (generator default) | Lab lifetime is months, the CA is private and per deployment | Rotation = delete `.runtime/certs`, run `prepare` + `up` |
| `wazuh-wui` is an API administrator | The dashboard app needs it; n8n will get its own restricted user (`WAZUH_N8N_API_PASSWORD`) in the response sprint | Loopback-only API |
| The platform depends on WSL mirrored networking + Docker Desktop | Needed for Ansible and the platform on one laptop | Revert = delete `.wslconfig`; fallback SP-2 (Wazuh in a VM) |

---

## 9. Verification (2026-12-16)

`python scripts/verify-cloud-logging.py --target local --siem` generates benign events. For each one, it checks:
1. that it was **written at the source**;
2. that it is **searchable in the SIEM**, querying `wazuh-alerts-*` as the read-only `pfa-viewer` and scoped to this run (run id, unique source port, start time).

| Run (UTC) | Result |
|---|---|
| 11:39 | VERIFIED: 31 PASS (K8s latency measured from the run start: fixed) |
| 11:48 | **FAILED** (network events missing *at the source*): verifier defect 8, the packet was never sent. The SIEM correctly had nothing to show |
| **11:51** | **VERIFIED: 31 PASS, 0 FAIL**, evidence `reports/raw/logging-verification-20261216T115129Z.json` |

Latency from source to SIEM: ≤ 2 s for every source except Suricata flows, which take 70 s. Suricata writes a flow record only when the flow times out. Details: [log-ingestion.md §6](log-ingestion.md#6-verification-results).

`python scripts/siem.py health` → **HEALTH: PASS**:
- 3 containers running;
- cluster green;
- 3 agents active;
- 0 dropped or discarded events;
- every source fresh.
