# Known limitations

Everything the platform does **not** do, or does only partly, as of Sprint 12 (2026-12-22). Each item says why and
what it affects. Results that depend on these limits are reported as such in
[reports/end-to-end-validation.md](../reports/end-to-end-validation.md); nothing below is counted as verified.

## 1. Scope of the lab

| # | Limitation | Consequence |
|---|---|---|
| L1 | **The cloud control plane is emulated** (AL-01): Kubernetes audit and MinIO stand in for AWS CloudTrail and S3 | the detections prove the method; AWS-specific behaviour is tested only with replayed records |
| L2 | **The AWS track is not deployed** (DEC-001; no account, no credentials, no state). CloudTrail events are real records from the public flaws.cloud dataset, **replayed**, with anonymised IPs | AWS detections and PB-01/PB-02 on AWS are tested on replayed data only; their responses are recommendations |
| L3 | **No public IPs in the lab** (AL-02); run mode blocks Internet egress | threat-intelligence and geo detections are triggered with labelled test events; live AbuseIPDB lookups use chosen IPs |
| L4 | **vm-bastion is powered off** (host memory); its agent is disconnected | DET-01 on the bastion, and PB-03 on vm-bastion, are not exercised live; vm-web stands in |
| L5 | **Single-node SIEM**, 7-day retention (AL-04) | no high availability; no long-term hunting |

## 2. Detection

| # | Limitation | Consequence |
|---|---|---|
| L6 | Vulnerability detection is **disabled** on this host: the feed update rewrites tens of GB of the non-sparse Docker disk | no CVE findings (siem-deployment.md defect 13) |
| L7 | The syscollector **process inventory is off** on the lab VMs | live process context comes from audit/sudo/Falco telemetry; the isolation script snapshots `ps`/`ss` |
| L8 | No baseline or anomaly models (UEBA); detections are rules and thresholds | novel behaviour without a rule is not detected |
| L9 | DET-18 has no false-positive replay: no corpus of real enrichments exists (L3) | its false-positive rate is unknown |
| L10 | Each Sprint 10 attack test ran once | the delays (median 1.16 s) are single observations, not distributions |
| L11 | From the original PFA scenario list, bucket exfiltration, cryptominer and container escape are not simulated | partial coverage of PH4-03 |
| L12 | Kubernetes audit and Falco events are bursty, so a silence monitor would raise false alarms | a dead Kubernetes-audit or Falco feed alone is caught only by the host-level and pipeline monitors (section 4) |

## 3. Response

| # | Limitation | Consequence |
|---|---|---|
| L13 | The SOAR has no GUI case board (CLI, JSON API, e-mail) and no analyzer marketplace (DEC-019) | analysts work from `soarctl.py` and Mailpit |
| L14 | No automated response for Kubernetes identities, AWS, vm-k3s or the manager | recommendations only (by design: allow-lists) |
| L15 | Notifications go to Mailpit, a local mail catcher, not a real mailbox or chat | a production deployment needs a real SMTP relay (notification-setup.md) |
| L16 | The SIEM monitors run every 2 min and throttle e-mails for 10 min | a second burst inside 10 min is not e-mailed again (it is in the index and the SOAR) |
| L17 | Expected-activity rules trust the `soar-responder` key (101156, 101126) | a stolen responder key would look expected; reconcile with the SOAR audit log (not automated) |
| L18 | The SOAR audit log stays in its volume; it is not shipped to the SIEM | its integrity is protected by the hash chain, but a host compromise could delete it |

## 4. Operations and security

| # | Limitation | Consequence |
|---|---|---|
| L19 | The indexer's HTTP layer accepts TLS 1.2 only | changing it affects the dashboard and Filebeat; left as a decision |
| L20 | Deployment certificates are valid for 10 years | no rotation exercised; a leaked key stays valid until replaced by hand |
| L21 | The Wazuh API's default `wazuh` user keeps the administrator role (its default password is changed, verified); `ops` has passwordless sudo on the VMs | broad administrator identities remain, protected by secrets and key-only SSH |
| L22 | The Terraform state holds secrets in clear (local backend) | mitigated by owner-only ACLs (Sprint 12); a remote encrypted backend is not used |
| L23 | **No alert-index snapshots**; the backup is on the same disk until copied by hand | indexed alerts are lost with the Docker disk (backup-and-recovery.md) |
| L24 | The Docker data disk never shrinks by itself | periodic manual compaction (operations-runbook.md, section 6) |
| L25 | The 16 GB host cannot run everything at once (TheHive, MISP, vulnerability detection, vm-bastion) | the platform choices are shaped by capacity (DEC-007, DEC-008, DEC-019) |
| L26 | Recovery times were not measured end to end | the 1-2 h estimate for a rebuild is not timed |

## 5. Found by the Sprint 12 fault tests (residual after the fixes)

| # | Limitation | Consequence |
|---|---|---|
| L27 | A silent source is noticed after up to about 20 min (15-min window plus the 5-min monitor schedule; measured 1 173 s in F1b) | an outage shorter than the window is never reported as silence; the events themselves are recovered (agent buffer, MinIO queue) |
| L28 | Duplicate events are **not** de-duplicated in the SIEM: a replayed or re-sent record is indexed and alerted again (F4: 2 alerts for 2 copies) | the SOAR correlates them into one case and one e-mail; alert counts in dashboards can be inflated by re-sends |
| L29 | While the indexer is down, the SOAR cannot read alerts; it catches up from the index when it returns (F2a) | cases and e-mails are delayed by the outage, never created from a stale source; the SIEM monitors are also paused |
| L30 | When the threat-intelligence provider is unreachable, enrichment is skipped (status event 100172), not retried later (F6) | alerts raised during a provider outage never receive a reputation; detection itself is unaffected |
| L31 | The MinIO audit queue is an `emptyDir`: it survives a MinIO process restart, not the loss of the pod | events queued during a collector outage are lost if the MinIO pod is rescheduled at the same time |
| L32 | Integration tests must run one at a time (shared WSL, kill switch, monitor throttle) | the end-to-end suite takes about 1.5 h sequentially |
