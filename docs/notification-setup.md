# Notification setup (Sprint 6)

Alert notifications use OpenSearch **Alerting** monitors and the **Notifications** plugin. Both are built into the Wazuh indexer 4.14.11, so no extra service sits in the detection path. Configuration: [config/alerts/](../config/alerts/). Analyst procedures: [analyst-workflow.md](analyst-workflow.md).

---

## 1. Architecture

```
wazuh-alerts-*  --(query monitor, every 2-5 min)-->  trigger (Painless on hit count)
                                                        |  throttled action
                                                        v
                        Notifications channel "PFA SOC e-mail" (soc@pfa.lab)
                                                        |  SMTP, internal Compose network
                                                        v
                         mailpit:1025  (lab mail catcher, UI http://127.0.0.1:8025)
```

**Why Mailpit in the lab:**
- Delivery can be **tested and demonstrated** without any external account, credential or Internet dependency.
- It is a pinned image (`axllent/mailpit:v1.34.1@sha256:1c0beb8d…`), with SMTP on the internal network only and the web UI on loopback.

**For production**, keep the monitors and replace the channel:
- an authenticated TLS SMTP relay: `smtp_account.method: "ssl"` or `"start_tls"`, with the credentials in the indexer keystore, never in this repository;
- or a webhook, Slack, Chime or Microsoft Teams channel. A Telegram bot fits through the webhook channel, as planned for the response sprint (DEC-007).

---

## 2. Monitors (`config/alerts/monitors.json`)

| Monitor | Every | Window | Condition | Severity | Throttle | Dashboard link |
|---|---|---|---|---|---|---|
| High severity alert | 2 min | 5 min | `rule.level >= 12`, ≥ 1 hit | 1 | 10 min | Threat |
| Detection rule fired (DET-xx) (Sprint 7, level 9 since Sprint 8) | 2 min | 5 min | `rule.groups: pfa_det` and `rule.level >= 9`, ≥ 1 hit | 2 | 10 min | Threat |
| Authentication failure burst | 5 min | 10 min | auth failed / refused groups, ≥ 5 hits | 2 | 15 min | Authentication |
| Kubernetes privileged activity | 2 min | 5 min | `pod_exec`, `rbac_change`, `secret_access` | 2 | 10 min | IAM |
| Storage access denied / config change | 5 min | 10 min | `minio_audit` + (`access_denied` or `config_change`) | 2 | 15 min | Storage |
| Container runtime threat | 2 min | 5 min | `falco` + priority Warning or higher | 2 | 10 min | Threat |
| Agent disconnected or stopped | 2 min | 5 min | rule 504, 506 or 101210 (DET-21 agent stop, Sprint 8) | 1 | 10 min | Health |
| Ingestion stalled on vm-k3s | 5 min | 15 min | **0** events from vm-k3s | 1 | 30 min | Health |

**Design choices:**
- **Rules decide, monitors route.** Monitors only select rule groups and levels that the Wazuh rules already assign (the IAM, storage and network visibility rules of Sprint 6, the ingestion rules, the built-in rules). Better detections later automatically improve the notifications.
- **Throttle on every action.** A burst sends one e-mail per window; analysts follow up in the dashboard linked in the message.
- **The absence of data is an alert.** "Ingestion stalled" catches a silent source that no event-based rule can see.

**Message format.** The e-mail is plain text. It gives:
- the monitor and trigger name, and the severity;
- the UTC window and the number of matching events;
- the 5 latest events (time, node, level, rule ID, description);
- a direct link to the right dashboard and the runbook.

Example, as received on 2026-12-20:

```
Subject: [PFA SOC] PFA - Kubernetes privileged activity (exec, RBAC change, secret read) (13 events)
Window (UTC): 2026-12-20T23:52:41.838Z - 2026-12-20T23:54:41.838Z
Matching events: 13
- 2026-12-20T23:53:46.614+0000 | vm-k3s | level 5 | rule 100113 | K8s RBAC change: create serviceaccounts falco by system:node:vm-k3s
...
Investigate: https://127.0.0.1:8443/app/dashboards#/view/pfa-d-iam
```

That first real e-mail revealed a tuning gap. All 13 events were ServiceAccount **token requests** (`subresource: token`, every pod start), not RBAC changes. Rule 100162 now drops only those, while creating or changing a ServiceAccount still alerts. It was tested with `wazuh-logtest` on the real line.

---

Sprint 7 test of the detection monitor: the final live detection run (2026-12-21 01:52 UTC) produced the e-mail *[PFA SOC] PFA - Detection rule fired (DET-xx) (29 events)* at 01:54:12 ([detection-engineering.md §3](detection-engineering.md#3-how-the-rules-were-tested)).

## 3. Deploy

```powershell
python scripts/alerts.py deploy   # channels (config_id) + monitors (by name): create or update, idempotent
```

The indexer `admin` account is used for deployment, because alerting configuration needs `alerting_full_access`. The read-only `pfa-viewer` cannot change monitors.

---

## 4. Test (run on 2026-12-21, 00:2x UTC)

```powershell
python scripts/alerts.py test
```

| Check | Result |
|---|---|
| Channel test message (Notifications `feature/test`) delivered to `soc@pfa.lab` | ✅ |
| Dry run of the 7 monitors (query and trigger evaluated, nothing sent) | ✅ 7/7 without error |
| **End to end:** a benign `exec` into shop-api (the verifier's marker) → K8s audit → rule 100114 → monitor on its own schedule → e-mail in the mailbox | ✅ **121 s** from event to mailbox |

**Throttle-aware test.** The first run reported a FAIL. The monitor had already e-mailed 3 minutes earlier for real cluster activity, and inside the 10-minute throttle a new event is correctly not e-mailed again. The test now reads the monitor's `last_notification_time` and waits for the throttle window before generating its event.

**Delivery latency budget:**
- event → indexed: ≤ 2 s ([log-ingestion.md §6](log-ingestion.md#6-verification-results));
- indexed → monitor run: ≤ the monitor interval (2 min);
- e-mail: under a second.

So an e-mail arrives about 2 minutes after the event.

---

## 5. Operating notes

- **Silence a known activity:** prefer a tuning rule (level 0) so the root cause is fixed everywhere. Use *Alerting → Monitors → disable* only for a planned window, and note it.
- **Acknowledge:** in *Alerting → Alerts*, acknowledging an active alert stops repeat notifications until its condition clears.
- **Health of the notification path:**
  - the "Ingestion stalled" monitor covers the data;
  - a weekly `python scripts/alerts.py test` covers the channel;
  - Mailpit keeps the last 2 000 messages.
