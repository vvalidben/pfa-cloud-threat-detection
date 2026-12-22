# Incident-response process (Sprint 11)

How a detection becomes a handled incident in the PFA lab. The process follows NIST SP 800-61 (preparation; detection
and analysis; containment, eradication and recovery; post-incident activity). It is automated by the lab's own
lightweight SOAR: [playbook-operations.md](playbook-operations.md) covers how to run it, and
[playbooks/](../playbooks/) holds the code.

## 1. Platform evaluation and choice

| | TheHive + Cortex | Shuffle SOAR | Lightweight custom engine (chosen) |
|---|---|---|---|
| What it is | Case management (TheHive) plus analyzers and responders (Cortex) | Open-source workflow SOAR with a visual editor and app library | Python standard-library service in the SIEM's Compose stack (`pfa-soar`) |
| Footprint | TheHive 5 + Cassandra + Elasticsearch: about 3 GB of RAM (architecture section 9) | Backend, frontend, Orborus workers and OpenSearch: several GB | 128 MB memory cap; one 18 MB image; no extra database |
| Case management | Full: tasks, observables, TLP/PAP, metrics | Basic | Cases with severity, observables, TLP/PAP, timeline and actions, using TheHive's field names ([case-schema.json](../config/case-management/case-schema.json)) |
| Approval gates | Responders run when an analyst clicks them; no one-time approval token | Workflow user-input steps | One-time token per action, with analyst name and reason, expiry and audit |
| Least privilege | Cortex holds the responder keys | Apps hold the credentials | One identity per system, each limited to what the playbooks need |
| Fits this lab | No: the 16 GB laptop runs the SIEM, two VMs and the workloads with its memory already committed | No: same memory problem, and a second OpenSearch next to the SIEM's | **Yes** |
| Main limit | - | - | No GUI case board (CLI, JSON API and e-mail); no analyzer marketplace |

**Decision (DEC-019):** a lightweight custom engine. It is the only option that fits the host and keeps every safety
rule in reviewable code: approval gates, allow-lists, kill switch, rate limit, re-verification and a hash-chained audit
log. Case fields follow TheHive's model, so moving to TheHive later is an export, not a redesign. This replaces the
Sprint 1 plan of n8n + TheHive (DEC-007).

## 2. Roles

| Role | Who in the lab | Does |
|---|---|---|
| SOC analyst | the student, from the Mailpit inbox and `soarctl.py` | reads cases, approves or rejects actions, requests rollbacks, closes cases |
| SOAR administrator | the student, with `SOAR_ADMIN_TOKEN` | turns automated actions on and off (kill switch) |
| SOAR (automation) | `pfa-soar` | intake, enrichment, investigation, case, notification; runs **only approved** actions |
| Platform owner | the student | Terraform and Ansible changes, credential rotation |

## 3. Severity and response targets

| Case severity | From the triggering rule | Response target (lab) |
|---|---|---|
| 4 critical | level 14 and above | approval decision within 15 min |
| 3 high | level 12-13 | within 30 min |
| 2 medium | level 9-11 | within 4 h |
| 1 low | below 9 (context) | next working session |

Approval requests expire after 60 minutes, so a stale request can never be approved late. Response targets are lab
conventions; the measured times are in [playbook-operations.md](playbook-operations.md) section 7.

## 4. Lifecycle

1. **Preparation.** Detections are deployed and verified (Sprints 7-10). The SOAR identities are provisioned with least
   privilege: the MinIO responder by Terraform, the indexer and Wazuh API users by `siem.py bootstrap`, and the isolation
   script by Ansible. The kill switch is **off** by default.
2. **Detection and analysis (automatic).** The SOAR polls the SIEM every 15 s for the trigger rules of its three
   playbooks. Each alert is routed to a playbook, which then:
   - identifies the target (identity, bucket or host) and checks the containment allow-list;
   - enriches it and investigates the related events in a 60-minute window;
   - opens a case and e-mails the analyst.
   Repeated alerts for the same target within 30 minutes join the same case: one case, one e-mail.
3. **Decision (human).** Every containment is a *proposed* action. The e-mail states the impact, the rollback and the
   commands. The analyst approves or rejects with the one-time token, their name and a reason. **Nothing high-impact
   happens without this.**
4. **Containment (automatic after approval).** Before acting, the SOAR checks four things: the kill switch, the rate limit
   (one action per target per 10 minutes), that the alert still exists in the SIEM (a forged or deleted alert is
   refused), and the allow-list. It saves evidence (the state before the action), acts, verifies the result and e-mails
   the outcome with a one-time rollback token.
5. **Eradication and recovery (human-led).** Root cause, credential rotation, rebuilds. These remain analyst tasks,
   guided by each playbook's recommendations. **Rollback** restores the exact previous state with its own one-time
   token: it is an approval too.
6. **Post-incident.** The analyst closes the case with a reason: lessons learned, or "expected" for planned activity.
   Pending approvals are withdrawn. The case timeline and the hash-chained audit log are the record.

## 5. What is automated and what is not

| Automated without approval | Needs explicit approval | Never automated |
|---|---|---|
| intake, routing, correlation | disable a lab MinIO identity (PB-01) | anything on platform identities (`minio-admin`, `soar-responder`), the sanctioned public bucket, the manager or vm-k3s |
| enrichment and investigation (read-only) | remove public access from a lab bucket (PB-02) | Kubernetes RBAC changes, AWS changes (recommendations only) |
| case creation, notification, audit | isolate a lab VM (PB-03) | deleting data, users or VMs |
| expiry of stale approvals | every rollback | |

## 6. Evidence and audit

- **Before every action:** the previous user status, the previous bucket policy or the agent status is stored with the
  action. PB-03's isolation script also snapshots processes, sockets and sessions on the host
  (`/var/ossec/logs/pfa-isolation-<case>-<time>.txt`).
- **Audit log:** `/data/audit.jsonl` in the `soar_data` volume. It records every intake, step, case, notification,
  approval (including refused tokens), action, verification, rollback, kill-switch change and closure. Each record holds
  the SHA-256 of the previous one: `soarctl.py audit` verifies the chain, and the offline tests prove that an edited
  record is detected.
- **Tokens:** approval and rollback tokens exist only in the e-mail. The SOAR stores their SHA-256, never the token, as
  the tests check.
- **SIEM view:** the SOAR's approved responses are visible in the SIEM as expected-activity rules (DET-15 101156,
  DET-12 101126, level 3), so the response does not open a new incident about the responder. Reconcile them with the
  audit log: a responder action without a matching audit record is a compromise of the responder key.

## 7. Communication

Notifications go by e-mail through Mailpit (the lab mail catcher: `http://127.0.0.1:8025`). Per case there is one e-mail
at creation, one per executed action and one per rollback. The kill switch, expiries and failures are in the audit log;
a failed e-mail is recorded in the case timeline and never blocks the case. For production, see
[notification-setup.md](notification-setup.md) (real SMTP relay or chat).
