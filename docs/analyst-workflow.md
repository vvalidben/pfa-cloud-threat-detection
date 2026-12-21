# Analyst workflow (Sprint 6)

How a SOC analyst uses the platform day to day. Dashboards: [dashboard-guide.md](dashboard-guide.md). Alert e-mails: [notification-setup.md](notification-setup.md). Formal response playbooks (SOAR, TheHive) come with the response sprint (DEC-007); this document covers detection, triage and escalation with the tools deployed today.

---

## 1. Shift start (10 minutes)

1. **Is the SIEM healthy?** Open *PFA SOC - 8. SIEM Infrastructure Health* (last 24 h):
   - every agent shows `active`;
   - every log source in *Source freshness* has an event in the last hours;
   - no rule 504/506 events.

   From a terminal: `python scripts/siem.py health` (exit 0 = PASS).
2. **Overnight alerts:** check the mailbox (Mailpit http://127.0.0.1:8025 in the lab) for `[PFA SOC]` e-mails since the last shift.
3. **Overview:** *2. Security Events Overview* (24 h): compare the severity split and top rules with yesterday. A new rule in the top 10 or a new node deserves a look.
4. **Triage queue:** *7. Threat Detection Overview* → saved search *SOC - Suspicious activity triage queue*.

---

## 2. Triage an alert (per alert, ~5 minutes)

| Step | Where | Question |
|---|---|---|
| 1. Read | Discover, the alert document | Which rule (`rule.id`, `rule.description`), level, node (`agent.name`), source file (`location`)? |
| 2. Scope the identity | Filter bar: identity field (`data.user.username`, `data.dstuser`, `data.srcip`, `data.accessKey`) | Is this identity expected? What else did it do in the same window (*3. IAM*, *4. Authentication*)? |
| 3. Scope the resource | Filter bar: resource (namespace, bucket, port, node) | Who else touched it? |
| 4. Timeline | Time picker ±30 min around `timestamp`; the dashboard timelines | Isolated event, repeated, or part of a sequence (login → privilege → access)? |
| 5. Context | *1. Cloud* (vulnerabilities of the node), *6. Network* (connections from/to the source IP) | Exposed vulnerable package? Unusual destination? |
| 6. Decide | — | **False positive** (document the reason, propose a tuning rule), **benign true positive** (expected admin activity: note who confirmed it) or **incident** (§4). |

Evidence to keep in the ticket:
- the alert `_id` and the saved search URL (*Share → Copy link*, with the time range);
- `full_log` (the original line);
- the related events.

---

## 3. Common cases in this lab

| Signal | First checks | Usually benign when | Suspicious when |
|---|---|---|---|
| **K8s exec into a pod** (100114, e-mail "Kubernetes privileged activity") | `data.user.username`, target pod, time; Falco "Terminal shell in container" at the same time | `system:admin` during a documented admin or verification run (the verifier's `pfa-verify-*` markers) | any other identity, a ServiceAccount (e.g. `ci-runner`), outside a change window |
| **K8s API denied (401/403)** (100112) | identity, verb, resource | the `logging-probe` canary (every verification run) | a ServiceAccount enumerating `secrets`, `roles`, `pods/exec` (discovery) |
| **Secret read by a non-system identity** (100115) | identity, namespace | none expected in this lab | always investigate (credential access, T1552) |
| **MinIO 4xx / config change** (100141/100142) | `data.accessKey`, `data.api.name`, `data.remotehost` | anonymous `pfa-verify-*` bucket probes (verifier) | `PutBucketPolicy`, `AddUser`, a known key suddenly denied (key misuse) |
| **Authentication failures** (burst e-mail) | `data.srcip`, `data.dstuser`, node | the probe's refused key (verifier) | many accounts from one IP (spraying), many attempts on one account (brute force) |
| **Falco Warning+** | `data.rule`, `data.output_fields.k8s.ns.name`, container | none expected (platform noise is excepted) | shell or sensitive file read in a workload container |
| **Firewall blocks** | `data.srcip` → `data.dstip:data.dstport` | verifier port 2323 from 10.10.10.1 | the attacker VM (.66) scanning, repeated blocks to admin ports |
| **Agent disconnected** (504) | *8. Health*, node reachable? | planned VM stop | unexplained silence on a node = possible tampering (DET-16) |

---

## 4. Escalation (until the SOAR sprint)

1. **Severity:**
   - *High* (level 12+ or an identity compromise suspected) → escalate immediately to the on-call (binôme partner);
   - *Medium* → same shift;
   - *Low* → daily review.
2. **Contain manually** if the playbook is clear and allowed by the rules of engagement ([rules-of-engagement.md](rules-of-engagement.md)). Examples:
   - disable the MinIO key (`mc admin user disable`);
   - delete a rogue RoleBinding;
   - stop the attacker VM.

   Note every action with its time (UTC).
3. **Record:** the alert IDs, saved-search links, the timeline, the decision and the actions. These become TheHive cases once the response sprint lands.

---

## 5. Tuning loop

A false positive is fixed at the right layer, never by deleting data:
1. Confirm the pattern on real data (Discover, 7 days).
2. Write the narrowest possible rule in `config/siem/wazuh/rules/pfa_tuning_rules.xml`: child of the noisy rule, matching the benign pattern only, level 0.
3. Test it with `wazuh-logtest` on the real line, then `python scripts/siem.py bootstrap`.
4. Document it in [dashboard-guide.md §4](dashboard-guide.md#4-data-quality-work-done-for-the-dashboards-sprint-6).

Example from Sprint 6: pod `veth` interfaces entering promiscuous mode produced 678 level-10 alerts. Rule 100160 silences only `veth*`, so a promiscuous `lab0` on bastion would still alert.
