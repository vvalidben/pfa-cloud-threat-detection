# Dashboard guide (Sprint 6)

Eight SOC dashboards on the Wazuh dashboard (OpenSearch Dashboards 2.19.7), built from **indexed fields only**. Analyst procedures: [analyst-workflow.md](analyst-workflow.md). Alert e-mails: [notification-setup.md](notification-setup.md). Field reference: [log-schema.md](log-schema.md).

**Access:**
- **URL:** https://127.0.0.1:8443 → *Dashboards*, titles starting with **"PFA SOC -"**.
- **Accounts:** `pfa-viewer` (read-only analyst, recommended for demos) or `admin` (break-glass). Passwords are in `.env`.
- **Certificate:** the browser warns because the certificate is issued for `wazuh.dashboard` by the private deployment CA.
- **Time:** every timestamp is UTC.

---

## 1. How the dashboards are built

| Property | How |
|---|---|
| Real fields only | `scripts/dashboards.py` reads the live field list of each index pattern and **refuses to deploy** a panel whose field has no indexed data or is not aggregatable. 52 field references were checked on 2026-12-20. |
| Real telemetry | Alerts of the lab sources (Sprints 4-5 + workloads), the vulnerability scanner, agent monitoring and manager statistics. |
| Reproducible | Generated objects with stable IDs (`pfa-d-*`, `pfa-v-*`, `pfa-s-*`); `deploy` overwrites; `export` writes [config/dashboards/pfa-soc-dashboards.ndjson](../config/dashboards/pfa-soc-dashboards.ndjson). |
| Rendering checked | `scripts/dashboard_screenshots.py` opens every dashboard in Chrome **as `pfa-viewer`**, counts the panels, fails on any panel error and saves the screenshots below. Result 2026-12-21: **8/8 dashboards, 88 panels, 0 errors, 0 empty panels**. |
| Same layout everywhere | Header (purpose and sources), **filter bar**, 4 headline numbers, a timeline, then breakdowns and an embedded saved search. |

**Filtering by identity, resource and time:**
- **Filter bar:** drop-down controls for identity (`data.user.username`, `data.dstuser`, `data.srcip`, AWS identity type), resource (K8s resource/namespace, bucket, S3 operation, destination port) and node.
- **Time:** the time picker (default *Last 24 hours*; health: *Last 7 days*).
- **Drill-down:** click any slice, bar or table row to filter on it.

**Index patterns** (IDs as the Wazuh app expects them):

| Pattern | Time field | Content |
|---|---|---|
| `wazuh-alerts-*` | `timestamp` | Every alert (rule level >= 3) |
| `wazuh-states-vulnerabilities-*` | none (current state) | CVE findings per node and package |
| `wazuh-monitoring-*` | `timestamp` | Agent status every 15 min |
| `wazuh-statistics-*` | `timestamp` | Manager `remoted` counters |

Severity bands (`rule.level`), used everywhere: **Low 3-6**, **Medium 7-11**, **High 12+**.

---

## 2. The dashboards

### 1 - Cloud Infrastructure Overview (`pfa-d-cloud`)
The private cloud as a whole:
- events and nodes reporting;
- Kubernetes API audit volume;
- Critical + High CVEs;
- events over time per log source (`location`);
- events per node;
- K8s API activity (identity × verb × resource);
- AWS API activity (CloudTrail replay: service × call);
- vulnerabilities per node and severity;
- most vulnerable packages.

![Cloud Infrastructure Overview](img/dashboards/pfa-d-cloud.png)

### 2 - Security Events Overview (`pfa-d-security`)
- Headline numbers: alerts, Medium, High, distinct rules fired.
- Alerts over time by severity band and the severity distribution.
- Top rules, MITRE ATT&CK tactics, alerts per node by severity.
- The saved search *High and medium severity alerts*.

![Security Events Overview](img/dashboards/pfa-d-security.png)

### 3 - IAM Monitoring (`pfa-d-iam`)
- **Headline numbers:** IAM-relevant events, denied API requests (K8s 401/403, CloudTrail errors), K8s privilege events (exec, RBAC change, secret read by a non-system identity), sudo executions.
- **Activity:**
  - IAM activity over time;
  - Kubernetes identities and actions (with HTTP code);
  - Linux privilege use (`sudo`: user → target);
  - AWS IAM API calls (replay);
  - the saved search *Kubernetes exec, RBAC and secret access*.

![IAM Monitoring](img/dashboards/pfa-d-iam.png)

### 4 - Authentication Monitoring (`pfa-d-auth`)
- Headline numbers: successful, failed and refused authentications (SSH, PAM, PostgreSQL `FATAL`), distinct source IPs, sessions opened.
- Outcome over time (success vs failure).
- Authenticated accounts, logins by source IP and account.
- The saved search *Authentication failures*.

![Authentication Monitoring](img/dashboards/pfa-d-auth.png)

### 5 - Storage Security Monitoring (`pfa-d-storage`)
- **MinIO audit (LS-10):** object operations, denied requests, configuration changes, operations over time, HTTP status distribution, buckets × operations × clients.
- **S3 API calls** from the CloudTrail replay.
- **Audited file access:** auditd key × program (canary, credential reads).
- The saved search *Storage denied requests and configuration changes*.

![Storage Security Monitoring](img/dashboards/pfa-d-storage.png)

### 6 - Network Activity Monitoring (`pfa-d-network`)
- **Suricata (LS-05, mirrored lab segment):** events by type over time (flow, DNS, TLS, SSH, HTTP), protocols, top conversations, DNS names queried, top destination ports.
- **ufw blocks (LS-19):** source → destination:port, decoded by `pfa_decoders.xml` (Sprint 6).

![Network Activity Monitoring](img/dashboards/pfa-d-network.png)

### 7 - Threat Detection Overview (`pfa-d-threat`)
What needs an analyst:
- Medium + High alerts and Falco runtime events.
- Suspicious identity events and Critical CVEs.
- Detections over time (level >= 5).
- ATT&CK techniques observed, container runtime events (Falco priority × rule × namespace) and vulnerability severity.
- The **triage queue** saved search.

![Threat Detection Overview](img/dashboards/pfa-d-threat.png)

### 8 - SIEM Infrastructure Health (`pfa-d-health`)
- Agent status over time and the last status per agent (`wazuh-monitoring-*`).
- Ingestion rate per node.
- **Source freshness:** last event per log file.
- Events received by the manager (`remoted`).
- Agent and SIEM lifecycle events (502-506).

![SIEM Infrastructure Health](img/dashboards/pfa-d-health.png)

---

## 3. Saved searches (Discover → Open)

| Saved search | Query (KQL) | Used in |
|---|---|---|
| SOC - High and medium severity alerts | `rule.level >= 7` | 2 |
| SOC - Authentication failures | `rule.groups:(authentication_failed or authentication_failures or invalid_login) or rule.groups:pfa_ls11` | 4 |
| SOC - Privileged commands (sudo, root commands) | `rule.groups:sudo or data.audit.key:root_cmd` | — |
| SOC - Kubernetes API denied requests | `rule.groups:k8s_audit and rule.groups:access_denied` | — |
| SOC - Kubernetes exec, RBAC and secret access | `rule.groups:(pod_exec or rbac_change or secret_access or admin_change)` | 3 |
| SOC - Storage denied requests and configuration changes | `rule.groups:minio_audit and rule.groups:(access_denied or config_change)` | 5 |
| SOC - CloudTrail IAM activity and errors (replay) | `rule.groups:aws_cloudtrail and (data.aws.eventSource:iam.amazonaws.com or data.aws.errorCode:*)` | — |
| SOC - Firewall blocks | `rule.id:100104` | — |
| SOC - Falco runtime events | `rule.groups:falco` | — |
| SOC - Agent and SIEM health events | `rule.id:(502 or 503 or 504 or 505 or 506)` | 8 |
| SOC - Suspicious activity triage queue | level >= 7 or denied / exec / secret / RBAC / Falco / auth failures | 7 |

---

## 4. Data quality work done for the dashboards (Sprint 6)

The first field inventory (7 646 alerts) showed that two benign platform behaviours made up most of the volume, and that IAM, storage and network had almost no indexed data:

| Finding | Before | Change | Verified |
|---|---|---|---|
| 678 of 680 level-10 alerts were "Device enables promiscuous mode" | every pod `veth` joining the CNI bridge | `pfa_tuning_rules.xml` 100160: `veth*` only → level 0; any other device still alerts at 10 | logtest on a real line |
| 3 953 of 3 967 firewall alerts | IPv6 link-local multicast from new pods on `cni0` | 100161: that pattern only → level 0 | logtest |
| ufw blocks had no fields | built-in `kernel` decoder | `pfa_decoders.xml`: src, dst, protocol, ports, interface | logtest (IPv4 + IPv6) |
| IAM: 8 K8s audit events indexed (canaries only) | base rule level 0 | 100112-100116: denied, RBAC change, exec/attach, secret read by non-system identity, cluster-admin write | logtest on real exec / RBAC / admin events |
| Storage: 1 MinIO event indexed | only 4xx and config changes | 100143: object operations (Put/Get/Delete/List/Copy) | logtest |
| Network: canary flows only | built-in Suricata children at level 0 | 100106 (flow, ssh, anomaly, fileinfo) + 100107 (under built-in http/dns/tls) ≈ 880 events/h | logtest on dns, tls, flow |
| First real alert e-mail = 13 ServiceAccount token requests | 100113 also matched `subresource: token` (every pod start) | 100162: token requests only → level 0; creating a ServiceAccount still alerts | logtest on the real line + a variant without subresource |
| Falco alerts missing from the index after 00:00 on 2026-12-21 (the manager had alerted them) | **mapping conflict** created by 100143: MinIO's `tags` is an object, Falco's a list of strings, both in `data.tags`. The first source of the day fixed the type, and Filebeat dropped the other with HTTP 400 (MinIO object events on 12-20, Falco on 12-21) | Fluent Bit renames MinIO's field to `minio_tags`; index template `pfa-alerts-overrides` ([pfa-alerts-template.json](../config/siem/indexer/pfa-alerts-template.json), applied by `siem.py bootstrap`) pins `data.tags` to keyword; the 12-21 index was reindexed with MinIO's `tags` moved to `minio_tags` (9 591 docs before and after, Filebeat paused) | new Falco and MinIO events indexed; verifier 24 PASS. 4 Falco alerts (00:12-00:27 on 12-21) and the MinIO object events that had `tags` on 12-20 stay missing from the index; the Falco ones are in the manager's `alerts.json` |
| CloudTrail panels empty in a 24 h window | the replay events dated from 2026-12-17 | `replay-cloudtrail.py` run again (2 batches, 5 000 records → 2 025 alerts) | panels populated |

The alerts recorded **before** the tuning (up to 2026-12-20 13:40 UTC) still contain that noise: the indices are evidence and are not edited. It ages out with the 7-day retention. Use a time range after that point for demonstrations.

---

## 5. Export and re-import

```powershell
python scripts/dashboards.py export   # -> config/dashboards/pfa-soc-dashboards.ndjson
```

Import in another OpenSearch Dashboards 2.x: *Dashboards Management → Saved objects → Import* (overwrite), or `POST /api/saved_objects/_import?overwrite=true` with the file. The index patterns come with the export. The data must have the same fields (same Wazuh ruleset + PFA rules).
