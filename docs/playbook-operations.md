# Playbook operations (Sprint 11)

Operating the PFA SOAR (`pfa-soar`) and its three playbooks. The process and the platform choice are in
[incident-response-process.md](incident-response-process.md).

## 1. Components

| Part | Where |
|---|---|
| Engine: intake, cases, approvals, actions, audit | [playbooks/soar/core.py](../playbooks/soar/core.py), [connectors.py](../playbooks/soar/connectors.py), service [`__main__.py`](../playbooks/soar/__main__.py) |
| Playbooks | [pb01_suspicious_iam.py](../playbooks/pb01_suspicious_iam.py), [pb02_storage_exposure.py](../playbooks/pb02_storage_exposure.py), [pb03_compromised_vm.py](../playbooks/pb03_compromised_vm.py) |
| Isolation action (runs on the VM) | [playbooks/actions/pfa-isolate.sh](../playbooks/actions/pfa-isolate.sh), installed by Ansible (`roles/wazuh_agent`, tag `pfa_isolate`) on vm-web and vm-bastion |
| Analyst CLI | [playbooks/soarctl.py](../playbooks/soarctl.py) |
| Settings, allow-lists, least-privilege definitions | [config/case-management/](../config/case-management/) |
| Container | service `pfa-soar` in [config/siem/docker-compose.yml](../config/siem/docker-compose.yml): Python 3.12 Alpine (pinned digest), user `nobody`, read-only root filesystem, no capabilities, 128 MB, API on 127.0.0.1:8090 only |
| State | volume `soar_data`: `soar.db` (cases, actions, timeline), `audit.jsonl` (hash-chained audit), `root-ca.pem` (deployment CA) |
| Tests | [tests/playbooks/](../tests/playbooks/): offline (synthetic alerts) and live (`run_live.py`) |

## 2. Least-privilege identities

Each system gets its own identity for the SOAR, limited to what the three playbooks need. Secrets come from `.env`
(`init_env.py --add-missing`) as environment variables; nothing is in a file of the repository.

| System | Identity | May | May not | Provisioned by |
|---|---|---|---|---|
| Wazuh indexer | `pfa-soar`, role `pfa_soar_reader` | read `wazuh-alerts-*` | anything else (no cluster permission, no write) | `siem.py bootstrap` |
| Wazuh API | `pfa-soar`, role `pfa_soar` | `agent:read` and `syscollector:read`; `active-response:command` on agents **002, 003 only** | configuration, rules, agents, groups, any other agent | `siem.py bootstrap` |
| MinIO | `soar-responder` | `GetBucketPolicy`, `PutBucketPolicy`, `DeleteBucketPolicy`, `ListBucket` on `shop-invoices`, `backups`, `pfa-dettest-*`; `admin:GetUser`, `EnableUser`, `DisableUser` | read or write objects; anything on `shop-public-assets` (explicit deny); create or delete users | Terraform `minio-soar-bootstrap` Job |
| Lab VM | the agent's `wazuh-execd` runs `pfa-isolate` | isolate or release the host, snapshot evidence | anything else | Ansible |

Verified live (2026-12-22):
- with the `soar-responder` key, object read and write, policy changes on `shop-public-assets`, and `AddUser` were all refused (403);
- reading user status, reading bucket policies and listing one object name were allowed.

## 3. Day-to-day use

```
python playbooks/soarctl.py cases                          # list (newest first)
python playbooks/soarctl.py show PFA-20261222-0016          # enrichment, investigation, actions, timeline
python playbooks/soarctl.py approve A-xxxxxxxx --token <from the e-mail> --analyst <name> --reason "<why>"
python playbooks/soarctl.py reject  A-xxxxxxxx --token <...> --analyst <name> --reason "<why>"
python playbooks/soarctl.py rollback A-xxxxxxxx --token <rollback token from the 'action executed' e-mail> --analyst <name> --reason "<why>"
python playbooks/soarctl.py close PFA-... --analyst <name> --reason "<lessons learned / expected activity>"
python playbooks/soarctl.py actions on|off --analyst <name>   # kill switch, needs SOAR_ADMIN_TOKEN (.env)
python playbooks/soarctl.py audit                          # verify the audit hash chain
```

E-mails are in Mailpit at `http://127.0.0.1:8025`. **Actions are off by default:** while they are off, an approved action
is recorded as a dry run and changes nothing.

## 4. The playbooks

Every playbook follows the same ten parts. The table gives each playbook's specifics; the engine enforces the parts
marked "engine" identically for all three.

### 4.1 PB-01 Suspicious IAM activity

| Part | Implementation |
|---|---|
| Trigger | DET-15 alerting rules 101150-101155: IAM change or refused IAM call, from MinIO, Kubernetes tokens or the AWS replay |
| Enrichment | MinIO identity: status, policies, groups (`admin:GetUser`), source IP, user agent. Kubernetes and AWS identities: groups, source IPs, user agent, verb and resource from the alert |
| Investigation | every alert of the identity in the 60-minute window: counts by rule, refused calls, source IPs, other detections, an assessment |
| Incident | case "Suspicious IAM activity by <type> <id>" with the identity and IPs as observables |
| Notification | e-mail with the case, the proposed action, its impact and rollback, and the approve/reject commands |
| Approval gate | engine: one-time token, analyst name, reason, 60-minute expiry |
| Response | MinIO identity on the allow-list (`shop-api`, `pfa-dettest-*`): **disable the user** (`set-user-status disabled`) |
| Error handling | engine and connectors; user status verified after the action |
| Audit | engine (hash-chained log, case timeline); the SIEM shows the response as rule 101156 (expected) |
| Rollback | set the user status back to its saved previous value; verified |
| Not automated | Kubernetes ServiceAccounts (no RBAC rights: rotate the token, contain its pods), AWS (track inactive), platform keys |

### 4.2 PB-02 Public cloud storage exposure

| Part | Implementation |
|---|---|
| Trigger | DET-12 exposure rules 101120 (MinIO policy set) and 101122-101124 (AWS replay) |
| Enrichment | current bucket policy, one object name (`ListBucket` with `max-keys=1`, no object read), who changed it and from where |
| Investigation | public grants found in the policy (read, list, write); an **anonymous probe** that confirms or rules out the exposure; anonymous requests seen since (clients, objects); every event on the bucket |
| Incident | case "Public storage exposure: bucket <name>" with the bucket, the changing key and the anonymous clients as observables |
| Notification | e-mail as above |
| Approval gate | engine |
| Response | bucket on the allow-list: **remove the public statements and keep any private ones** (`PutBucketPolicy`, or `DeleteBucketPolicy` if nothing remains) |
| Error handling | engine; verified by policy analysis and a second anonymous probe |
| Audit | engine; the SIEM shows the responder's policy write as rule 101126 (expected) |
| Rollback | put back the exact saved policy. This **re-exposes** the bucket, which is why it needs its own token; verified by comparing the policies |
| Not automated | `shop-public-assets` (sanctioned public bucket, also denied in the responder policy), AWS buckets |

### 4.3 PB-03 Suspected compromised virtual machine

| Part | Implementation |
|---|---|
| Trigger | DET-23 (101230-101237), DET-03 Linux (101030-101033), DET-21 host (101211-101214). Not 101210: a stopped agent cannot be isolated |
| Enrichment | Wazuh API: OS, IP, status, version, groups, last keep-alive, network interfaces, listening ports |
| Investigation | process and authentication context from the SIEM for that agent: sudo commands, root executables (auditd), SSH logins and failures by source, other detections. The syscollector process inventory is off on the lab VMs, so the telemetry is the live process context |
| Incident | case "Suspected compromised VM <name> (agent <id>)" with the host, IP and executables from world-writable directories as observables |
| Notification | e-mail as above |
| Approval gate | engine |
| Response | agent on the allow-list (002 vm-web, 003 vm-bastion): active response `!pfa-isolate isolate <case> <ttl>`, which works as follows: |
| | 1. Snapshots evidence (processes, sockets, sessions, last logins). |
| | 2. Drops **all** traffic, including established connections and IPv6, except the agent's link to the manager and SSH from 10.10.10.1. |
| | 3. Arms a systemd timer that releases the host after the TTL (3 600 s) if nobody does. |
| Error handling | engine; the action fails if the active response is not delivered; the agent must still be active 20 s later |
| Audit | engine; the isolation script logs to the agent's `active-responses.log` and syslog |
| Rollback | `!pfa-isolate release <case>`: firewall chains removed, timer cancelled; verified |
| Not automated | vm-k3s (runs the cluster, MinIO and most log sources: contain its workloads instead), the manager |

## 5. Safety rails (engine, all playbooks)

| Rail | Behaviour | Proven by |
|---|---|---|
| Explicit approval | no high-impact action without a valid one-time token, analyst name and reason | offline tests; live: a wrong token is refused (403) in all three playbooks |
| Expiry | a request older than 60 min can no longer be approved | offline test |
| Allow-lists | targets outside them get a case and a recommendation, never an action | offline tests (6 cases); live: the cases about `minio-admin` and `soar-responder` |
| Kill switch | while actions are off, an approval is a dry run (default: off) | offline test; live: on only during the tests, then restored |
| Rate limit | one action per target per 10 min | offline test; live: a second PB-03 run 8 min after the first was **refused** |
| Re-verification | the alert must still be in the SIEM when the action runs (forged or deleted alerts are refused) | offline test |
| Evidence first | the previous state is saved before acting and is what rollback restores | offline and live tests |
| Error isolation | a failing connector marks the step; a bad alert never stops intake | offline tests |
| Notification retry (Sprint 12) | an e-mail that cannot be sent is queued in an outbox and retried by the poller (1 to 15 min backoff); approval and rollback tokens are issued only when the message is delivered, so a queued message holds no usable token, and an approval left unseen past its expiry is re-issued on delivery | offline tests; live: Mailpit stopped, case opened, e-mail delivered on retry (Sprint 12 fault F5) |
| Audit | hash-chained log; edits detected; tokens never stored in clear | offline tests; live: chain intact (205 records) |

## 6. Tests

| Level | What | Result |
|---|---|---|
| Offline (`pytest tests/playbooks`) | 34 tests (32 in Sprint 11, 2 for the Sprint 12 outbox) with **synthetic alerts** derived from real lab alerts and fake connectors: the three playbooks end to end, approval gate, expiry, rejection, kill switch, rate limit, forged alert, allow-lists, correlation, connector, mail and action failures, closing, audit chain, least-privilege definitions, isolation script, notification outbox | 34/34 |
| Live (`python tests/playbooks/run_live.py`) | per playbook, a safe lab scenario raises the real detection; the runner checks nothing changed before approval, refuses a wrong token, approves from the e-mail, checks the containment **independently**, rolls back, checks the restore, closes the case and cleans up | **32/32** (run `20261222T011110Z`, `reports/playbook-test-results.csv`) |

Live scenarios (lab only; the triggers run from WSL through the Sprint 10 attacker, which checks the allow-list):
- **PB-01:** a disposable MinIO user `pfa-dettest-ir-<id>-user` with the built-in readonly policy tries `AddUser` (403).
  - After approval it is disabled: `GetBucketLocation` returns 403 instead of 200.
  - After rollback it works again, and the user is then removed.
- **PB-02:** a disposable bucket is made public-read; an anonymous read returns 200.
  - After approval the read returns 403.
  - After rollback it returns 200 again, by design. The bucket is then deleted.
- **PB-03:** a marked copy of `/bin/true` runs from `/tmp` on vm-web.
  - After approval vm-web cannot reach the k3s API (12 firewall rules), while SSH from 10.10.10.1 and the agent link
    still work.
  - After rollback the rules are gone and the API is reachable again.

## 7. Measured times (live run 20261222T011110Z)

| Playbook | Alert → case | Trigger → analyst e-mail | Approval → contained | Rollback |
|---|---|---|---|---|
| PB-01 | 13.9 s | 20.6 s | 0.1 s | 0.1 s |
| PB-02 | 17.9 s | 20.5 s | 0.1 s | < 0.1 s |
| PB-03 | 10.8 s | 16.0 s | 20.2 s (incl. the 20 s agent check) | 20.1 s |

"Alert → case" is mostly the 15-second poll interval. The human approval time is not included: it is the analyst's
decision.

## 8. Findings during the sprint

| # | Finding | Fix |
|---|---|---|
| IR-1 | The isolation script waited for end-of-file on stdin, but `wazuh-execd` writes one line and keeps the pipe open. The script hung, so the first live PB-03 isolation did nothing (caught by the independent check) | read one line with a timeout; offline test added |
| IR-2 | The SOAR's own approved actions raised DET-15 and DET-12 alerts and opened new cases about the responder | expected-activity rules 101156 and 101126 (level 3, responder key and exact API only), with logtest regression cases from the real events |
| IR-3 | A child rule placed before its parent in the same file loads without error but never matches | rule moved; `validate.py` now refuses it (regression test) |
| IR-4 | `bootstrap` re-set the SOAR's Wazuh API password on every run, which revokes its tokens: the next action failed with 401 | the password is updated only if it no longer works; the connector re-authenticates once on 401 |
| IR-5 | The indexer's HTTP layer accepts only TLS 1.2 (`opensearch.yml`) | the SOAR uses TLS 1.3 to the Wazuh API and 1.2 to the indexer, both fully verified. Enabling 1.3 on the indexer affects the dashboard and Filebeat, so it is left as a decision |
| IR-6 | Docker Desktop bind mounts from Windows are unreadable for non-root containers | the public deployment CA is copied into the SOAR's volume by bootstrap |
| IR-7 | A new pod can be refused by the network-policy controller for a few seconds ("connection refused") | the test's MinIO Jobs restart the same pod (`OnFailure`, backoff 6), like the bootstrap Job |

## 9. Troubleshooting

- **`/health` unreachable:** run `docker logs pfa-siem-pfa-soar-1`. A missing secret stops the service at start: run
  `init_env.py --add-missing`, then `siem.py bootstrap`.
- **`poll_failed` in the audit log:** the SIEM is restarting, or the indexer password changed (`siem.py bootstrap`
  re-applies it).
- **An action is `dry_run`:** the kill switch is off (`soarctl.py actions on`).
- **An action is `refused`:** the rate limit, the allow-list or re-verification blocked it; the result says which.
- **A host stays isolated:** run `soarctl.py rollback`; on the VM console, `/var/ossec/active-response/bin/pfa-isolate --release-local operator`;
  otherwise the timer releases it after the TTL.
