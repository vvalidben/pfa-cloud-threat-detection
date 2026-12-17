# Log schema: timestamps and fields (Sprint 5)

How events are normalised in the SIEM. Field names below were read from **real indexed alerts** on 2026-12-16, not from documentation. Pipeline: [log-ingestion.md](log-ingestion.md).

---

## 1. Time

| Rule | Implementation | Verified |
|---|---|---|
| Every clock in UTC | VMs `Etc/UTC` + NTP (`timedatectl`: `NTPSynchronized=yes`); containers `TZ=UTC`; dashboard displays UTC (`dateFormat:tz`) | bastion, web, k3s and the host agreed to the second (2026-12-16 10:49:37-39Z) |
| ISO 8601 everywhere | rsyslog high-precision format `2026-12-16T11:49:54.397571+00:00`; Suricata `…+0000`; Kubernetes `…Z` | `wazuh-logtest` pre-decoded the rsyslog timestamps without a custom decoder |
| Two times per alert | `timestamp` = when the manager analysed the event (UTC); the **event time** stays in the source field (table below) | source → SIEM latency = `timestamp − event time` (measured: ≤ 2 s, Suricata 70 s) |

| Source | Event time field (in the alert) |
|---|---|
| syslog / auth / ufw (LS-01, LS-19) | `predecoder.timestamp` |
| auditd (LS-02) | inside `full_log`: `msg=audit(<epoch>.<ms>:<serial>)` |
| Suricata (LS-05) | `data.timestamp`, `data.flow.start`, `data.flow.end` |
| Kubernetes audit (LS-06) | `data.requestReceivedTimestamp` (received), `data.stageTimestamp` (completed) |

Detection timing (MTTD) is measured from `timestamp` minus the attack start written in the scenario file (architecture §6.2). It therefore includes the ingestion latency on purpose.

---

## 2. Common fields (every alert)

| Field | Meaning | ECS-like name used in rule documentation |
|---|---|---|
| `timestamp`, `@timestamp` | analysis time (UTC) | `event.ingested` |
| `agent.name`, `agent.id`, `agent.ip` | VM that collected the log | `host.name`, `agent.id` |
| `manager.name` | `wazuh.manager` | `observer.name` |
| `location` | collected file (e.g. `/var/log/auth.log`) | `log.file.path` |
| `decoder.name` | `sshd`, `kernel`, `auditd`, `json`… | `event.module` |
| `rule.id`, `rule.level`, `rule.description`, `rule.groups` | matched rule; `rule.groups` contains `pfa_lsNN` (source) and `pfa_canary` (test events) | `rule.id`, `event.severity`, `rule.name`, `event.category` |
| `full_log` | original line, unchanged | `event.original` |
| `data.*` | decoded fields (below) | per source |

---

## 3. Per-source fields

### LS-01 authentication and system log (`decoder.name: sshd`, syslog)

| Wazuh field | ECS-like |
|---|---|
| `data.srcip`, `data.srcport` | `source.ip`, `source.port` |
| `data.dstuser` | `user.name` |
| `predecoder.program_name`, `predecoder.hostname` | `process.name`, `host.hostname` |

### LS-02 auditd (`decoder.name: auditd`)

| Wazuh field | ECS-like |
|---|---|
| `data.audit.key` (`pfa_canary`, `identity`, `log_tamper`, `root_cmd`…) | `tags` / `event.action` |
| `data.audit.auid` (login uid, survives sudo), `data.audit.uid`, `data.audit.euid` | `user.audit.id`, `user.id`, `user.effective.id` |
| `data.audit.exe`, `data.audit.command`, `data.audit.pid`, `data.audit.ppid` | `process.executable`, `process.name`, `process.pid`, `process.parent.pid` |
| `data.audit.file.name`, `data.audit.syscall`, `data.audit.success` | `file.path`, `event.action`, `event.outcome` |

### LS-19 ufw block (`decoder.name: kernel`)

The interesting fields are in `full_log` (`[UFW BLOCK] IN= SRC= DST= PROTO= SPT= DPT=`). The kernel decoder does not split them. Detections that need them use a regex on `full_log`, or a custom decoder in the detection sprint. ECS-like: `source.ip/port`, `destination.ip/port`, `network.transport`.

### LS-05 Suricata EVE (`decoder.name: json`)

| Wazuh field | ECS-like |
|---|---|
| `data.event_type` (`flow`, `dns`, `tls`, `ssh`, `alert`…; `stats` excluded) | `event.dataset` |
| `data.src_ip`, `data.src_port`, `data.dest_ip`, `data.dest_port`, `data.proto` | `source.*`, `destination.*`, `network.transport` |
| `data.community_id` | `network.community_id` (cross-source flow correlation) |
| `data.flow.bytes_toserver/toclient`, `pkts_*`, `state`, `reason` | `network.bytes`, `network.packets` |

### LS-06 Kubernetes API audit, the cloud control-plane trail (`decoder.name: json`)

| Wazuh field | ECS-like | CloudTrail equivalent |
|---|---|---|
| `data.user.username`, `data.user.groups` | `user.name`, `user.roles` | `userIdentity.arn` |
| `data.verb` | `event.action` | `eventName` |
| `data.objectRef.resource`, `namespace`, `name`, `apiVersion` | `cloud.service.resource`, `orchestrator.namespace` | `requestParameters` |
| `data.responseStatus.code`, `reason` | `http.response.status_code`, `event.outcome` | `errorCode` (`AccessDenied`) |
| `data.sourceIPs` | `source.ip` | `sourceIPAddress` |
| `data.annotations.authorization.k8s.io/decision` | `event.outcome` | — |
| `data.auditID` | `event.id` | `eventID` |
| `data.pfa.source` = `LS-06`, `data.cloud.provider` = `pfa-private-cloud`, `data.cloud.service` = `kubernetes-api` | `cloud.provider`, `cloud.service.name` | `eventSource` |

The three `pfa.*` / `cloud.*` fields are **added at collection** by `<label>` in `config/agents/groups/k3s-node/agent.conf`. Queries can therefore select cloud audit events without knowing the file path.

Audit events reach about **560 fields** (RequestResponse bodies of RBAC writes). The manager limit was raised from 256 to 1024 so that none is dropped ([siem-deployment.md §8](siem-deployment.md#8-defects-found-during-deployment-all-fixed-and-re-verified), defect 5).

### LS-14 / LS-18 AWS (prepared, not active) and LS-15 CloudTrail replay (active)

When the AWS track is activated, the `aws-s3` wodle puts CloudTrail records under `data.aws.*`: `data.aws.eventName`, `data.aws.userIdentity.arn`, `data.aws.sourceIPAddress`, `data.aws.errorCode`, `data.aws.eventTime` (event time). This mapping is the reference the Kubernetes table above follows. The **LS-15 replay** produces the same `data.aws.*` fields (verified 2026-12-17); replayed events carry `data.aws.log_info.s3bucket = pfa-replay:flaws.cloud` and `data.aws.log_info.replay_run`, and keep their original 2017 `data.aws.eventTime`: always filter on these fields so replayed history is never read as current activity.

---

## 4. Naming conventions

- Custom tags are rule groups `pfa_*`, plus agent labels `pfa.source` / `cloud.*`. The decoded fields of a source are never renamed. Rule documentation (Sigma files) uses the ECS-like names above, so the detections stay portable (architecture §6.2).
- `pfa_lsNN` = log source ID of architecture §6.1. `pfa_canary` = benign test event: every detection must exclude it.
