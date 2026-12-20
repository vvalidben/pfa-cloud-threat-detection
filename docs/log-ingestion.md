# Log ingestion (Sprint 5)

How each log reaches the SIEM, how collection is configured and forwarded, how ingestion health is monitored, and what was measured. Deployment: [siem-deployment.md](siem-deployment.md). Fields and timestamps: [log-schema.md](log-schema.md). Source-side configuration (Sprint 4): [cloud-audit-logging.md](cloud-audit-logging.md).

---

## 1. Pipeline

```
source log file (VM, UTC)  ──►  Wazuh agent (logcollector, buffer)  ──AES 1514──►  manager remoted
      │                                                                                 │
      └─ Sprint 4 configuration                                                         ▼
                                                     analysisd: pre-decoding → decoders → rules
                                                                                         │ level ≥ 3
                                                                                         ▼
                                       alerts.json ──► bundled Filebeat ──TLS──► indexer: wazuh-alerts-4.x-YYYY.MM.DD
                                                                                         │
                                                                     dashboard (127.0.0.1:8443), scripts, n8n later
```

- **Only alerts are indexed.** Events that match a rule of level ≥ 3 reach `wazuh-alerts-*`. Archives (every event) are off by default (§5).
- **Making test events visible.** The *ingestion rules* (§3) raise the verifier's own benign events, and two whole sources (ufw blocks, K8s audit), to a level where they are indexed.

---

## 2. Sources and collection

Collection is defined **per agent group**:
- `config/agents/groups/<group>/agent.conf` is mounted into the manager, which pushes it to the agents in `merged.mg`.
- The agent's own `ossec.conf` (`config/agents/ossec.conf.j2`) holds only the connection, the buffer and the FIM/SCA/inventory modules.
- Adding a log source therefore needs **no agent redeployment**.

| Group | Agents | Location | `log_format` | Source | Status |
|---|---|---|---|---|---|
| `lab-linux` | bastion, web, k3s | `/var/log/auth.log` | syslog | LS-01 authentication (sshd, sudo) | ✅ verified in SIEM |
| | | `/var/log/syslog` | syslog | LS-01 system log | ✅ verified in SIEM |
| | | `/var/log/audit/audit.log` | audit | LS-02 auditd (PFA keys) | ✅ verified in SIEM |
| | | `/var/log/ufw.log` | syslog | LS-19 guest firewall blocks | ✅ verified in SIEM |
| | | `/var/log/dpkg.log` | syslog | package changes | collected |
| | | modules | — | LS-03 FIM (realtime on `/etc/ssh`, `/etc/sudoers.d`, `/etc/pfa`), SCA, inventory | running |
| `web-sensor` | web | `/var/log/suricata/eve.json` | json | LS-05 network flows (mirrored segment) | ✅ verified in SIEM |
| `k3s-node` | k3s | `/var/lib/rancher/k3s/server/logs/audit.log` | json + labels `pfa.source`, `cloud.provider`, `cloud.service` | LS-06 **Kubernetes API audit = cloud control-plane audit** | ✅ verified in SIEM |
| (manager) | — | `aws-s3` wodle | — | LS-14 CloudTrail, LS-18 S3 access logs | prepared, **disabled** (AWS track not activated, DEC-001) |
| (manager) | — | `/var/pfa/replay/cloudtrail-replay.json` (host folder `C:/pfa-lab/replay`, read-only) | json | **LS-15 CloudTrail replay**: real records of the public flaws.cloud dataset (SHA-256 pinned), wrapped exactly like the aws-s3 module output so the **built-in AWS rules** apply; marked `aws.log_info.s3bucket = pfa-replay:flaws.cloud` + `replay_run` | ✅ verified in SIEM 2026-12-17 (2 000 records → 96 alerts: 80202, 80203, 80253) |

Workload sources, deployed 2026-12-20 (`envs/k8s-workloads`, role `web_legacy`; rules `pfa_workload_rules.xml`, each tested with `wazuh-logtest` on a real line before activation):

| Group | Location | Source | Rule (level) | Status |
|---|---|---|---|---|
| `web-sensor` | `/var/log/nginx/access.log` (apache) + `error.log` | LS-04 legacy Nginx | built-in web rules; 100120 canary (5) | ✅ verified in SIEM |
| `k3s-node` | `/var/log/pfa/falco.json` | LS-07 Falco (modern eBPF, JSON) | 100130 base (0), 100131 Notice+ (3) | ✅ verified in SIEM |
| `k3s-node` | `/var/log/pfa/containers.json` (Fluent Bit, kubernetes filter) | LS-09 shop-api JSON logs, LS-11 PostgreSQL | 100151 orders (3), 100152 refused DB connection `FATAL` (3) | ✅ verified in SIEM |
| `k3s-node` | `/var/log/pfa/minio-audit.json` (audit webhook → Fluent Bit) | LS-10 MinIO audit | 100140 base (0), 100141 4xx (3), 100142 config changes (3) | ✅ verified in SIEM |

Still to come: LS-08 CoreDNS query log (needs the CoreDNS `log` plugin) and LS-13 CSPM (detection sprints).

### 2.1 Forwarding settings (agent)

| Setting | Value | Why |
|---|---|---|
| Manager | `10.10.10.1:1514/tcp`, AES | flow F1 |
| Enrollment | `10.10.10.1:1515`, password, name = inventory hostname, groups by inventory group | no anonymous agents; deterministic names |
| `notify_time` / `time-reconnect` | 20 s / 60 s | fast disconnection detection (§4) |
| Client buffer | 10 000 events, 500 EPS | absorbs Suricata bursts and manager outages; **measured**: events written during a 3-minute outage were delivered on reconnection (§6) |
| Package | 4.14.11, `dpkg hold` | agent never newer than the manager |

---

## 3. Ingestion rules (`config/siem/wazuh/rules/pfa_ingestion_rules.xml`)

These rules are not detections; detections arrive in `detections/rules/wazuh/` in the detection sprints. They do two jobs:
- They make the verifier's benign events searchable.
- They tag every source with a group `pfa_lsNN`, which the freshness check uses.

| Rule | Parent | Matches | Level | Group |
|---|---|---|---|---|
| 100100 | — | `logger -t pfa-verify run=<id>` | 3 | `pfa_canary`, `pfa_ls01` |
| 100101 | 5715 sshd success | user `pfa-probe` | 3 | `pfa_canary`, `pfa_ls01` |
| 100102 | 5722 sshd "Connection closed" | refused key of `pfa-probe` | 3 | `pfa_canary`, `pfa_ls01` |
| 100103 | 80700 auditd | `audit.key = pfa_canary` | 3 | `pfa_canary`, `pfa_ls02` |
| 100104 | — | every `[UFW BLOCK]` (low volume: host-bound traffic) | 3 | `pfa_ls19` |
| 100105 | 86600 Suricata | `event_type=flow` to the closed test port 2323 | 3 | `pfa_canary`, `pfa_ls05` |
| 100110 | — | any Kubernetes audit event (`apiVersion audit.k8s.io/v1`) | 0 | `pfa_ls06` |
| 100111 | 100110 | user `system:serviceaccount:security:logging-probe` | 3 | `pfa_canary`, `pfa_ls06` |

**Tested before any agent ran:** real lines collected from the VMs went through `wazuh-logtest` via the API. 5 of 6 matched on the first try. The sixth exposed the 5722 parent issue, fixed before deployment ([siem-deployment.md §8](siem-deployment.md#8-defects-found-during-deployment-all-fixed-and-re-verified), defect 7).

---

## 4. Ingestion health monitoring

| Signal | Mechanism | Threshold | Tested 2026-12-16 |
|---|---|---|---|
| Agent stopped | built-in rule **506** | immediate | `systemctl stop wazuh-agent` → alert searchable after **13 s**; `health` = FAIL |
| Agent silent (network loss, crash) | built-in rule **504**, `agents_disconnection_time` 2 min (default 10) | 2 min + keepalive | outbound 1514 dropped with iptables → alert after **166 s**; agent recovered on its own |
| Agent status, version, groups, last keepalive | `scripts/siem.py health` (manager API) | any agent not `active` → FAIL | ✅ |
| Dropped / discarded events | `wazuh-analysisd` and `wazuh-remoted` daemon statistics | > 0 → WARN | 0 / 0 |
| Decoder overflow | manager `ossec.log` | — | 985 drops found and fixed (decoder limit), 0 since |
| Per-source freshness | last `wazuh-alerts` document per `pfa_lsNN` group | none in the window (default 24 h) → WARN | all 5 sources fresh |
| Indexer | cluster health, disk use | yellow → WARN, red → FAIL; disk ≥ 85 % → WARN | green, 10 % |
| Containers | `docker compose ps` | not running → FAIL | ✅ |

`health` exits 0 (PASS), 2 (WARN) or 1 (FAIL), so it can be scheduled. The n8n heartbeat (LS-17, SC-52) will call the same checks in the response sprint.

---

## 5. Retention

| Data | Where | Retention | Mechanism |
|---|---|---|---|
| Alerts | indexer `wazuh-alerts-*` | **7 days** | ISM `pfa-retention-7d` (attached to every existing and new index) |
| Agent monitoring / statistics | `wazuh-monitoring-*`, `wazuh-statistics-*` | 7 days | same policy |
| Indexer security audit | `security-auditlog-*` | 7 days | same policy |
| Archives (all events, campaigns only) | `wazuh-archives-*` | **3 days** | ISM `pfa-retention-3d` |
| Manager alert/archive files | `/var/ossec/logs/{alerts,archives}` | 7 days | pruned by `siem.py bootstrap` |
| Manager internal logs | `/var/ossec/logs/ossec.log*` | 7 days | `monitord.keep_log_days=7` |
| Container stdout logs | Docker | 3 × 10 MB per container | json-file options |
| Sources | VMs | auditd 5 × 50 MB, journald 7 d, K8s audit 7 d, Suricata daily rotation | Sprint 4 |

Disk budget (architecture §6.2, ≤ 30 GB): the indexer uses well under 1 GB after the first day. Watermarks are enabled at 90/95/97 %.

---

## 6. Verification results

Command: `python scripts/verify-cloud-logging.py --target local --siem` (run 2026-12-16 11:51 UTC, evidence `reports/raw/logging-verification-20261216T115129Z.json`).

| Event (generated by the verifier) | Found at source | Found in SIEM | Rule | Source → SIEM |
|---|---|---|---|---|
| syslog marker `run=<id>` | ✅ | ✅ | 100100 | 2 s |
| SSH login of `pfa-probe` | ✅ | ✅ | 100101 | 2 s |
| refused key for `pfa-probe` | ✅ | ✅ | 100102 | 2 s |
| auditd canary read by `pfa-probe` (uid filter) | ✅ | ✅ | 100103 | 2 s |
| ufw BLOCK, TCP/2323 from a unique source port | ✅ | ✅ | 100104 | < 1 s |
| Suricata flow record, same source port | ✅ | ✅ | 100105 | 70 s (flow timeout; the record is written only when the flow ends) |
| **K8s API audit: probe `get configmap` → 200** | ✅ | ✅ | 100111 | 2 s |
| **K8s API audit: probe `list secrets` → 403** | ✅ | ✅ | 100111 | 2 s |

**Verdict: VERIFIED (31 PASS, 0 FAIL).** Every check queries only documents of *this* run (run id, unique source port, start time), so events left by earlier runs cannot make a check pass. That lesson comes from Sprint 4, where one check was found passing on an earlier run's events.

**Buffering observed during the silent-agent test.** vm-bastion's events written during the outage were delivered when it reconnected: a ufw block at 11:57:29 and an SSH session plus sudo commands at 11:58:02-03, all indexed at 11:58:29-30. **No event was lost.**

---

## 7. Troubleshooting

| Symptom | Check |
|---|---|
| Agent `never_connected` / `disconnected` | `Test-NetConnection` is useless here (the listener is in WSL): from the VM, `bash -c '</dev/tcp/10.10.10.1/1514'`; the WSL rule: `Get-NetFirewallHyperVRule -Name PFA-Lab-WSL-agents` |
| Event at the source but not in the SIEM | `wazuh-logtest` with the real line (`PUT /logtest` on the manager API); is the rule level ≥ 3? |
| `Too many fields for JSON decoder` | `analysisd.decoder_order_size` in `config/siem/wazuh/local_internal_options.conf` |
| Rule change has no effect | `python scripts/siem.py bootstrap` (syncs the mounted files, restarts the manager) |
| Cluster yellow | `_cat/shards` for UNASSIGNED; `bootstrap` resets replicas to 0 |
