# Detection engineering (Sprints 7-8)

**Sprint 8** (sections 8-17) adds ten detections, a five-stage lifecycle with evidence per stage, threshold tuning, a false-positive replay of real telemetry, alert-storm controls, a coverage matrix, regression tests and a missing-telemetry inventory. **Sprint 7** (sections 1-7): five detections, built as code, deployed in the SIEM (Wazuh 4.14.11) and proven with real events: every alerting rule fires on its positive tests and stays silent on look-alike benign events, both through Wazuh's own rule engine (`wazuh-logtest`) and end to end in the running SIEM.

**Sprint 9** added a sixteenth detection, DET-18 (IP with a bad threat-intelligence reputation), with the AbuseIPDB enrichment it
depends on: see [threat-intelligence.md](threat-intelligence.md). DET-18 is `verified` (rule engine 9/9; live 2/2 with real AbuseIPDB lookups, 2026-12-21).

**Sprint 8 at a glance (2026-12-21):**

| | Result |
|---|---|
| Detections | **15** (78 alerting Wazuh rules + 9 expected-activity / context rules) |
| Stage reached | 15 **verified**: every live scenario passed and was found in the SIEM index (2026-12-21; DET-19 from its rerun, §13) |
| Deployed | 15/15 detection files, 87 rules loaded by the running manager, no load warning |
| Regression (`wazuh-logtest`) | **154/154** cases (77 real, 70 derived, 7 synthetic events) |
| Live verification | **96/96** scenarios on the final ruleset (real attack and benign activity in the lab, alert or silence checked in the index) |
| False-positive replay | 4 472 real lab events, 0 engine errors, **3 alerts**, all planned operator changes (§12); 6 before tuning |
| Sigma | 15 files, 42 rules + 6 correlations, `sigma check`: 0 errors, 0 issues (ATT&CK 20.1) |
| ATT&CK coverage | 44 techniques: 36 verified, 6 planned, 2 gaps |
| Offline tests | 150 passed (pytest); `validate.py` refuses any status the evidence does not support |

**Sprint 7 (sections 1-7):**

| | Result (2026-12-21) |
|---|---|
| Sprint 7 detections (verified) | **5**: DET-01, DET-07, DET-12, DET-15, DET-16 (29 alerting Wazuh rules + 4 expected-activity rules at level 0) |
| Rule-engine tests (`wazuh-logtest`) | **57/57** cases passed (36 positive, 21 negative) |
| Live tests (real events in the lab, alert required in `wazuh-alerts-*`) | **41/41** scenarios passed (29 positive, 12 benign) |
| Sigma specifications | 5 files, 14 rules + 1 correlation, `sigma check`: **0 errors, 0 issues** (ATT&CK 20.1) |
| Notification | Monitor *PFA - Detection rule fired (DET-xx)*: e-mail received 2 min after the live run started |
| Offline tests | 97 passed (pytest), `validate.py`: all checks PASS |

Files: [detections/](../detections/) (metadata, rules, generated CSVs) · [tests/detections/](../tests/detections/) · runner [scripts/test_detections.py](../scripts/test_detections.py) · catalogue [detections/catalogue.csv](../detections/catalogue.csv) · coverage [detections/attack-coverage.csv](../detections/attack-coverage.csv).

---

## 1. The framework

```
detections/metadata/DET-xx.yml     source of truth: every attribute of the detection (schema.json)
detections/rules/sigma/DET-xx.yml  portable specification (one Sigma rule per log source, + correlation)
detections/rules/wazuh/DET-xx.xml  implementation in the SIEM (one alerting rule per variant)
tests/detections/DET-xx/           positive.json, negative.json: real or derived events + expected rule
detections/catalogue.csv           generated: one row per detection (all attributes, results, files)
detections/attack-coverage.csv     generated: one row per ATT&CK technique (detections, coverage level)
```

**Lifecycle** (`status`, enforced by `scripts/validate.py` and the schema):

| Status | Meaning |
|---|---|
| `planned` / `optional` | Designed (Sprint 1) |
| `implemented` | Sigma + Wazuh rules + tests exist **and pass in `wazuh-logtest`** |
| `validated` | The tests also pass **end to end in the live SIEM** (`test_detections.py live`); results recorded in the metadata |
| `deprecated` | Kept for history; `superseded_by` names the replacement |

**Rule ids.** One block of ten per detection: DET-NN → `1010NN0`-`1010NN9` (DET-07 → 101070-101079), DET-An → `1019n0`-`1019n9`. The primary alert is the block's first id. The Sprint 1 plan (`1001xx`) collided with the ingestion and visibility rules written in Sprints 4-6 (for example DET-07's 100107 is the Suricata rule). All 27 detections were renumbered. The validator now rejects any id defined twice across `config/siem/wazuh/rules/` and `detections/rules/wazuh/`, and any id outside its detection's block.

**Conventions for the Wazuh files** (checked by the validator unless noted):
- every alerting rule starts its description with the DET id and carries `<mitre>`;
- the metadata `wazuh.variants` list equals the rules in the XML (id and level);
- every alerting rule is the expectation of at least one positive test case;
- no negative case may expect an alerting rule;
- outcome and exclusions are **child rules**: "refused" is a child that requires `errorCode` / `403`, and "expected activity" is a level-0 child (see finding F3);
- detections sit **above** the Sprint 6 visibility rules (level 10-12 vs 3-5), so they are evaluated first, and keep their groups (`k8s_audit`, `minio_audit`, `aws_cloudtrail`, `access_denied`...), so the dashboards and monitors still count the events.

**Deployment.** `config/siem/docker-compose.yml` mounts `detections/rules/wazuh/` read-only at `/pfa-detections`. `python scripts/siem.py bootstrap` copies each file to `etc/rules/zz_pfa_det_DET-xx.xml`, removes copies whose source is gone, and restarts the manager only if something changed (finding F2 explains the `zz_` prefix).

**Severity** follows the Wazuh level of the primary alert: Low 3-6, Medium 7-11, High 12-14, Critical 15. Refused attempts are one step lower than the successful action, except for logging tampering: an attempt to stop logging is High in both cases.

---

## 2. The five detections

All attributes are in the metadata files (linked). Below: the essentials.

### DET-01 Multiple failed authentication attempts · Medium · [metadata](../detections/metadata/DET-01.yml)

| | |
|---|---|
| Rule ids | 101010 non-existent user · 101011 failed password · 101012 other sshd failure (level 11) |
| Log source | LS-01 Linux auth (sshd), all nodes |
| Logic | 8 failures of the same family from the same `srcip` within 120 s (frequency correlation over built-in 5710 / 5760 / 5716); one alert per source per 120 s |
| Required fields | `srcip`, `srcuser`/`dstuser`, `program_name`, `hostname` |
| ATT&CK | T1110.001 Password Guessing, T1110.003 Password Spraying (Credential Access) |
| False positives | automation retrying with a revoked key or unknown user; internal scanner |
| Investigation | other events from the source; any later success (5715)?; which accounts were tried; internal or scanner?; same source against other nodes |
| Response | block the source (ufw); if a login succeeded: isolate, rotate keys, PB-02 |
| Positive tests | 8 invalid users (alert exactly at the 8th), 8 failed passwords, 8 failed public keys, spraying across 8 names; live: 9 attempts from the host |
| Negative tests | 7 failures; 8 failures from 8 sources; 10 successful logins; live: 3 failures |

### DET-07 Unauthorized privilege escalation · High · [metadata](../detections/metadata/DET-07.yml)

| | |
|---|---|
| Rule ids | 101070 K8s binding to cluster-admin/admin/edit (12) · 101071 K8s RBAC write refused (10) · 101072 sudo not in sudoers (10) · 101073 AWS admin-equivalent policy attached (12) · 101074 AWS policy/trust rewritten (12) · 101075/101076 AWS refused (10) · 101078 expected PfaLabAdmin (0) |
| Log sources | LS-06 K8s audit, LS-01 sudo, LS-14/LS-15 CloudTrail |
| Logic | grant of more privileges by an identity outside the approved administrators (K8s: `system:admin`, control plane; AWS: `PfaLabAdmin`), or any refused attempt |
| Required fields | K8s `verb`, `objectRef.*`, `requestObject.roleRef.name`, `responseStatus.code`, `user.username`; sudo `srcuser`, command; AWS `eventName`, `requestParameters.policyArn`, `errorCode`, `userIdentity.arn` |
| ATT&CK | T1098.006 Additional Container Cluster Roles, T1098.003 Additional Cloud Roles, T1548.003 Sudo (Privilege Escalation, Persistence) |
| False positives | new admin identity not yet approved; tool with a too-narrow ServiceAccount; un-provisioned sudoer; IaC under another identity |
| Investigation | who/where/what was granted to whom; planned?; earlier activity of the identity (exec, secrets, tokens, denials) |
| Response | remove the grant, disable the identity, review what it did, PB-03 / PB-01 |
| Positive tests | live: probe SA binds cluster-admin → 403; `pfa-probe` sudo on vm-web; real CloudTrail: AdministratorAccess attached, CreatePolicyVersion, UpdateAssumeRolePolicy, refused PutUserPolicy / AttachUserPolicy |
| Negative tests | live: administrator binds cluster-admin (server dry run, nothing stored); administrator sudo; real CloudTrail: SecurityAudit and ViewOnlyAccess attached; SA bound to `view` |

### DET-12 Public cloud storage exposure · High · [metadata](../detections/metadata/DET-12.yml)

| | |
|---|---|
| Rule ids | 101120 MinIO policy outside the allow-list (12) · 101121 refused (10) · 101122 S3 policy Principal `*` (12) · 101123 S3 ACL AllUsers/AuthenticatedUsers (12) · 101124 Block Public Access removed (12) · 101125 S3 refused (10) |
| Log sources | LS-10 MinIO audit, LS-14/LS-15 CloudTrail |
| Logic | MinIO: `PutBucketPolicy` 2xx on a bucket other than `shop-public-assets` (the audit record carries no policy, so every change is reviewed); AWS: the request itself must grant public access |
| Required fields | MinIO `api.name`, `api.bucket`, `api.statusCode`, `accessKey`; AWS `eventName`, `bucketName`, policy `Principal`, ACL `Grantee.URI`, `x-amz-acl`, `errorCode` |
| ATT&CK | T1530 Data from Cloud Storage (Collection) |
| False positives | MinIO: a *private* policy set by an administrator; AWS: a bucket that is public by design (allow-list it) |
| Investigation | read the effective policy; bucket content; anonymous reads after the change (audit `GetObject` with empty key); planned? |
| Response | revert at once; treat read objects as disclosed; disable a non-admin key; PB-01 |
| Positive tests | **live exposure proven**: test bucket, anonymous read 403 → public policy (alert) → anonymous read **200** → policy removed → 403 → bucket deleted; workload key refused; real CloudTrail public policy / AllUsers / AuthenticatedUsers / refused forms; Block Public Access removed (derived) |
| Negative tests | live: policy removed, object written to a private bucket; allow-listed bucket; real CloudTrail non-public policy and log-delivery ACL |

### DET-15 Suspicious IAM activity · Medium · [metadata](../detections/metadata/DET-15.yml)

| | |
|---|---|
| Rule ids | 101150/101151 AWS identity or credential created / refused · 101152/101153 MinIO IAM admin API / refused · 101154/101155 K8s ServiceAccount token minted / refused (all 10) · 101158, 101159 expected activity (0) |
| Log sources | LS-14/LS-15 CloudTrail, LS-10 MinIO audit, LS-06 K8s audit |
| Logic | creation of an identity or a credential (user, access key, console password, SSH key, service credential, MinIO user/service account, K8s token) by an identity other than the approved administrators, the kubelet and the controllers |
| Required fields | AWS `eventName`, `requestParameters.userName`, `userIdentity.arn`, `errorCode`; MinIO `api.name`, `api.statusCode`, `accessKey`; K8s `objectRef.*` (serviceaccounts/token), `user.username`, `responseStatus.code` |
| ATT&CK | T1136.003 Create Cloud Account, T1098.001 Additional Cloud Credentials (Persistence) |
| False positives | manual onboarding / rotation; Terraform creating workload identities; operator debugging token |
| Investigation | who created what for whom (backdoor = for another identity); planned?; what the new credential did |
| Response | deactivate the credential, disable a non-admin creator, review its use, PB-01 |
| Positive tests | live: workload key `AddUser` → 403; probe SA token for another SA → 403; operator token for `security/default`; real CloudTrail CreateUser, CreateLoginProfile, CreateAccessKey for another user, refused CreateAccessKey |
| Negative tests | the verifier's own probe token; kubelet token at pod start; administrator bucket listing |

### DET-16 Cloud audit logging disabled or modified · High · [metadata](../detections/metadata/DET-16.yml)

| | |
|---|---|
| Rule ids | 101160/101161 AWS logging stopped/changed / refused · 101162/101163 K8s logging workload changed / refused · 101164 namespace `monitoring` deleted · 101165/101166 MinIO configuration changed / refused (all 12) · 101167 status writes (0) |
| Log sources | LS-14/LS-15 CloudTrail, LS-06 K8s audit, LS-10 MinIO audit |
| Logic | any change to what records or ships audit evidence, by anyone (no identity excluded): StopLogging, DeleteTrail, UpdateTrail, PutEventSelectors, Config/flow logs/GuardDuty deletion; DaemonSets/ConfigMaps of Falco and Fluent Bit; MinIO `SetConfigKV` and related |
| Required fields | AWS `eventName`, `requestParameters.name`, `errorCode`, `userIdentity.arn`; K8s `objectRef.*`, `verb`, `responseStatus.code`, `user.username`; MinIO `api.name`, `api.statusCode`, `accessKey` |
| ATT&CK | T1685.002 Disable or Modify Cloud Log, T1685 Disable or Modify Tools (Defense Impairment). Before ATT&CK v20: T1562.008 / T1562.001 |
| False positives | planned upgrades (Helm/Terraform), planned trail or MinIO maintenance: each must match a change record |
| Investigation | what changed, by whom, allowed?; is logging still flowing (health dashboard, ingestion monitor)?; planned?; what happened in the gap |
| Response | restore logging first; measure the blind window; disable the identity if unplanned; PB-04 |
| Positive tests | live: Fluent Bit DaemonSet annotated (removed at once); probe SA deletes Falco (server dry run) → 403; workload key `SetConfigKV audit_webhook enable=off` → 403; real CloudTrail DeleteTrail, refused StopLogging, refused UpdateTrail |
| Negative tests | live: application Deployment annotated; DaemonSet status writes; real CloudTrail CreateTrail and StartLogging |

---

## 3. How the rules were tested

**Rule-engine tests:** `python scripts/test_detections.py logtest`.
- Every case of `tests/detections/DET-xx/{positive,negative}.json` is replayed through the manager's `wazuh-logtest` API, which uses the same ruleset as live analysis.
- Each case gets its own session (correlation state never leaks between cases), and the session is deleted afterwards (finding F9).
- **Positive:** some event must produce one of `expect`. With `expect_first_at`, the first alert must come at exactly that event: DET-01 fires at the 8th failure, not the 7th.
- **Negative:** the last event must fall to the expected *benign* rule (which proves the event was decoded and processed), and no event may produce an alerting rule of the detection.

**Live tests:** `python scripts/test_detections.py live`. Each scenario generates a real event in the lab, then requires the result in `wazuh-alerts-*`:
- **positive:** the DET alert with the run's marker;
- **benign:** the event's normal visibility alert is indexed (proof it was processed) and no DET alert has the marker.

Two benign CloudTrail records produce no alert at all by design. For those, a later record of the same replay batch being indexed proves they were read.

| Event generator | Used for |
|---|---|
| SSH from the host with a non-existent user (`IdentitiesOnly`, probe key) | DET-01 |
| `pfa-probe` (not a sudoer) running `sudo -S` with a wrong password | DET-07 |
| Low-privilege `security/logging-probe` ServiceAccount token: create binding, token, delete Falco | DET-07, 15, 16 (all refused) |
| Administrator: server-side dry run, annotation added and removed, 10-minute token | DET-07 negative, DET-16, DET-15 |
| Signed S3 / MinIO admin requests from the host (`scripts/lab_s3.py`, keys from `.env`, never printed or put on a command line) | DET-12, 15, 16 |
| Real CloudTrail records of the test files appended to the LS-15 replay file | AWS variants of DET-07, 12, 15, 16 |

**Safety:**
- every target is an allow-listed lab host;
- destructive requests are either refused (low-privilege identities) or server-side dry runs;
- the one real exposure uses a dedicated empty bucket that is removed;
- annotations are removed and tokens expire after 10 minutes;
- nothing is left behind (checked after each run).

**Where the test events come from** (`origin` field of every case):
- **real:** captured from the lab on 2026-12-21, or a record of the public flaws.cloud CloudTrail dataset, about 1.9 million records made by real attackers;
- **derived:** a real record with the edited fields named;
- **synthetic:** only 2 cases, where the lab cannot produce the event (password login is disabled, `Failed publickey` needs a verbose log level).

**Results 2026-12-21** (evidence `reports/raw/detection-tests-{logtest,live}-20261221T*.json`, git-ignored):

| Detection | logtest | live | Real-record coverage |
|---|---|---|---|
| DET-01 | 7/7 | 2/2 | real sshd lines; alert at exactly the 8th failure |
| DET-07 | 13/13 | 11/11 | 5 real CloudTrail positives (incl. AdministratorAccess), 2 real negatives |
| DET-12 | 13/13 | 12/12 | anonymous read proven 403 → 200 → 403; 5 real CloudTrail positives |
| DET-15 | 11/11 | 7/7 | 4 real CloudTrail positives |
| DET-16 | 13/13 | 9/9 | real DeleteTrail, StopLogging, UpdateTrail |
| **Total** | **57/57** | **41/41** | |

**Notification:**
- New monitor *PFA - Detection rule fired (DET-xx)*: `rule.groups: pfa_det`, level ≥ 10, every 2 min, throttle 10 min ([notification-setup.md](notification-setup.md)).
- It e-mailed the SOC mailbox at 01:54:12, 2 minutes after the final live run began. Extract:

```
Subject: [PFA SOC] PFA - Detection rule fired (DET-xx) (29 events)
- 2026-12-21T01:52:41.378+0000 | vm-k3s | level 12 | rule 101166 | DET-16 Attempt to modify MinIO configuration denied: SetConfigKV by key shop-api -> 403
- 2026-12-21T01:52:41.374+0000 | vm-k3s | level 10 | rule 101153 | DET-15 Suspicious IAM activity denied: MinIO AddUser by key shop-api -> 403
- 2026-12-21T01:52:40.813+0000 | wazuh.manager | level 12 | rule 101161 | DET-16 Attempt to disable cloud audit logging denied: UpdateTrail by arn:aws:iam::811596193553:user/Level6 -> AccessDenied
```

---

## 4. Findings

Each finding was found by a test that failed. None of them would have been caught by checking that the rules parse.

| # | Finding | Effect if missed | What was done |
|---|---|---|---|
| F1 | The Sprint 1 rule ids (`1001xx`) were already used by Sprint 4-6 ingestion rules | duplicate ids: the manager rejects or shadows rules | renumbered into blocks `1010NN0`; validator rejects collisions |
| F2 | Wazuh sorts rule files **by file name across all rule directories**: `DET-01.xml` loaded before `pfa_workload_rules.xml`, so the MinIO and K8s detections lost their parents (analysisd: "Signature ID 100140 not found") | 15 rules silently ignored | synced as `zz_pfa_det_DET-xx.xml` by `siem.py bootstrap` (no second `rule_dir`) |
| F3 | A **negated `<field>` never matches when the field is absent**: "no errorCode" and "not a status write" disabled every AWS success rule and the K8s logging rule | the most important variants never fire | outcomes and exclusions moved to child rules; no negation on optional fields |
| F4 | Rules competing for the same event run **highest level first**: a level-0 helper loses to a level-5 visibility rule, and at level 10 the built-in sshd correlation 5712 claims the 8th failure before DET-01 | DET-07 (helper design) and DET-01 never fire | detections at levels 10-12; DET-01 at 11 |
| F5 | **`<if_matched_group>` correlations never fire** in Wazuh 4.14.11, with or without `<if_group>`. The built-in 40111 *Multiple authentication failures* is written that way and never fired either. `<if_matched_sid>` accepts only one id | no group-wide brute-force detection | DET-01 = one correlation per failure family (limitation: alternating families needs 8 in one family) |
| F6 | Wazuh's `aws-eventnames` list lacks **DeleteTrail, UpdateTrail, PutEventSelectors, DeletePublicAccessBlock**, CreateTrail, StartLogging: the stock CloudTrail rule 80202 never fires for them | a deleted trail is invisible with the stock ruleset | DET-12/16 AWS rules hang under the base 80200 |
| F7 | Mapping conflict: AWS writes a policy `Principal` as `"*"` or as `{"AWS":"*"}`; the first of the day fixes the type, the other is **rejected by the indexer** (HTTP 400) | public-bucket alerts lost from the index (seen live) | template `pfa-alerts-overrides`: `bucketPolicy` stored, not indexed; today's index rebuilt (23 099 docs before and after, Filebeat paused with SIGSTOP) |
| F8 | ATT&CK v20 replaced T1562 (Impair Defenses) with T1685 and Defense Evasion with Stealth / **Defense Impairment**; Wazuh's bundled ATT&CK data predates v20 and also lacks T1098.006 | Sigma tags invalid; empty `rule.mitre` in alerts | Sigma and metadata use v20.1; Wazuh rules use the pre-v20 ids it knows (`legacy_techniques`) |
| F9 | Each `wazuh-logtest` session holds a full ruleset copy: ad-hoc testing with one session per call pushed the manager to its 1.5 GiB limit (1 300 % CPU, API timeouts) | SIEM outage during tests | the runner opens one session per case and deletes it |
| F10 | MinIO audits the request's SigV4 `Authorization` header (access-key id + per-request signature) and the root key id | key ids in the SIEM; no secret (the signature expires after 15 min) | fixtures redacted; backlog: drop `requestHeader.Authorization` in Fluent Bit |
| F11 | CloudTrail drops `requestParameters` on AccessDenied, and the K8s API server never decodes the body of a refused create (no `objectRef.name`) | refused attempts cannot be matched on the target | separate "refused" rules on event name / resource only (101076, 101071) |

---

## 5. ATT&CK coverage

[detections/attack-coverage.csv](../detections/attack-coverage.csv) is generated from the metadata and the threat model's technique list. It has 33 techniques:

| Coverage | Count | Techniques |
|---|---|---|
| validated | 10 | T1110.001, T1110.003, T1098.006, T1098.003, T1548.003, T1530, T1136.003, T1098.001, T1685.002, T1685 |
| planned | 21 | techniques of the 18 detections still planned or optional (DET-02 to DET-21 except the five above, DET-A5, DET-A6) |
| **gap** | 2 | **T1537** Transfer Data to Cloud Account (cross-account sharing: DET-12 detects *public* grants only); **T1685.006** Clear Linux or Mac System Logs (threat model TM-07, no detection designed) |

The four AWS-only designs DET-A1 to A4 are `deprecated`. Each was merged into the detection that now covers the same behaviour on AWS and on the private cloud: A1 → DET-16, A2 → DET-15, A3 → DET-07, A4 → DET-12.

---

## 6. Limits and next steps

- **DET-01** counts each failure family separately (F5).
- **DET-12 on MinIO** alerts on every bucket-policy change outside the allow-list, public or not, because MinIO does not audit the policy body.
- **Approved-identity exclusions** are names in the rules (`system:admin`, `PfaLabAdmin`). A compromised administrator is out of scope for DET-07 and DET-15; DET-16 deliberately excludes no one.
- **Validated live** means: real events produced in the lab by safe means, plus real AWS records replayed. The purple-team detonations of the attack sprint (Hydra, Stratus Red Team) will add evidence on the same rules.
- **Next:**
  - drop the MinIO `Authorization` header at ingestion (F10);
  - DET-02 (success after brute force, a sequence rule);
  - a T1537 variant in DET-12 (policy granting a foreign account);
  - a *Detections* dashboard panel.

## 7. Adding a detection

1. Write `detections/metadata/DET-xx.yml`; ids from the detection's block.
2. Write `rules/sigma/DET-xx.yml` (spec), `rules/wazuh/DET-xx.xml` (implementation) and `tests/detections/DET-xx/{positive,negative}.json` (real events where possible).
3. `python scripts/siem.py bootstrap` (deploy), then `python scripts/test_detections.py logtest --only DET-xx`. Set `status: implemented`.
4. Add a live scenario in `test_detections.py` and run `python scripts/test_detections.py live --only DET-xx`. Record the results in `validation`, then set `status: validated`.
5. `python scripts/build_matrix.py && python scripts/build_detection_catalogue.py && python scripts/validate.py`.

---

# Sprint 8: advanced detection rules

## 8. Where every detection stands

Five stages, each with its own proof (schema in `detections/metadata/schema.json`; evidence in
[reports/detection-test-results.csv](../reports/detection-test-results.csv), generated from the
evidence files by `test_detections.py report`, never typed by hand; `validate.py` refuses a status
the evidence does not support):

| Stage | Meaning | Proof |
|---|---|---|
| documented | complete metadata: description, severity, ATT&CK, required and missing telemetry, logic, false positives, investigation, response, test plan | schema |
| implemented | Sigma + Wazuh rules + positive/negative cases, validator-clean | `validate.py` |
| deployed | every rule loaded by the running manager | `test_detections.py deployed` (manager API + load log) |
| tested | every wazuh-logtest case passes | `test_detections.py logtest` |
| verified | live scenarios pass: real events in the lab, alert in the index | `test_detections.py live` |

| Detection | Status | documented | implemented | deployed (rules loaded) | tested (logtest cases) | verified (live scenarios) | false-positive replay |
|---|---|---|---|---|---|---|---|
| DET-01 Multiple failed authentication attempts | **verified** | yes | yes | 1/1 (2026-12-21) | 7/7 (2026-12-21) | 2/2 (2026-12-21) | 0 alerts |
| DET-07 Unauthorized privilege escalation | **verified** | yes | yes | 1/1 (2026-12-21) | 13/13 (2026-12-21) | 11/11 (2026-12-21) | 0 alerts |
| DET-12 Public cloud storage exposure | **verified** | yes | yes | 1/1 (2026-12-21) | 13/13 (2026-12-21) | 12/12 (2026-12-21) | 0 alerts |
| DET-15 Suspicious IAM activity | **verified** | yes | yes | 1/1 (2026-12-21) | 11/11 (2026-12-21) | 7/7 (2026-12-21) | 0 alerts |
| DET-16 Cloud audit logging disabled or modified | **verified** | yes | yes | 1/1 (2026-12-21) | 14/14 (2026-12-21) | 9/9 (2026-12-21) | 1 alerts |
| DET-19 Suspicious cloud API enumeration | **verified** | yes | yes | 1/1 (2026-12-21) | 7/7 (2026-12-21) | 4/4 (2026-12-21) | 0 alerts |
| DET-03 Unusual privileged identity creation | **verified** | yes | yes | 1/1 (2026-12-21) | 13/13 (2026-12-21) | 8/8 (2026-12-21) | 0 alerts |
| DET-13 Abnormal object storage access | **verified** | yes | yes | 1/1 (2026-12-21) | 5/5 (2026-12-21) | 2/2 (2026-12-21) | 0 alerts |
| DET-22 Suspicious outbound network activity | **verified** | yes | yes | 1/1 (2026-12-21) | 9/9 (2026-12-21) | 4/4 (2026-12-21) | 0 alerts |
| DET-06 Unusual cloud resource creation | **verified** | yes | yes | 1/1 (2026-12-21) | 9/9 (2026-12-21) | 7/7 (2026-12-21) | 0 alerts |
| DET-23 Suspicious Linux process execution | **verified** | yes | yes | 1/1 (2026-12-21) | 16/16 (2026-12-21) | 8/8 (2026-12-21) | 0 alerts |
| DET-21 Monitoring agent disabled | **verified** | yes | yes | 1/1 (2026-12-21) | 9/9 (2026-12-21) | 5/5 (2026-12-21) | 1 alerts |
| DET-24 Firewall or security group modification | **verified** | yes | yes | 1/1 (2026-12-21) | 14/14 (2026-12-21) | 10/10 (2026-12-21) | 1 alerts |
| DET-09 Container runtime anomalies | **verified** | yes | yes | 1/1 (2026-12-21) | 6/6 (2026-12-21) | 2/2 (2026-12-21) | 0 alerts |
| DET-14 Suspicious access patterns | **verified** | yes | yes | 1/1 (2026-12-21) | 8/8 (2026-12-21) | 5/5 (2026-12-21) | 0 alerts |

All 15 detections are verified on the final ruleset: the full live run of 2026-12-21 21:17 UTC (`detection-tests-live-20261221T211754Z`) passed every scenario except three DET-19 cases, which fell inside the `ignore` windows left by the previous run (designed storm control, §13). DET-19 was re-run alone after the windows expired (`…T213010Z`): 4/4. The report keeps the latest run of each detection.

DET-16 gained an expected-activity rule in Sprint 8 (101168, §12); the 21:17 live run included it (9/9).

## 9. The ten new detections

Every attribute (severity, ATT&CK, telemetry, logic, fields, false positives, investigation,
response, tests, tuning) is in `detections/metadata/DET-xx.yml` and in
[detections/catalogue.csv](../detections/catalogue.csv); the portable form is in
`detections/rules/sigma/` (15 files, `sigma check`: 0 errors, 0 issues against ATT&CK 20.1).

| # (brief) | Detection | Severity | Telemetry | Rules (alerting) | ATT&CK v20.1 | What fires |
|---|---|---|---|---|---|---|
| 6 | DET-19 Suspicious cloud API enumeration | Medium | LS-06, LS-10, LS-14/15 | 101190-101192 | T1580, T1613, T1619, T1087.004 | 10 refused calls by one identity in 60 s (K8s, MinIO) / 300 s (AWS, any event name) |
| 7 | DET-03 Unusual privileged identity creation | High | LS-01, LS-02, LS-06, LS-14/15 | 101030-101037 | T1136.001, T1098.007, T1548.003, T1649, T1098.003 | UID-0 or new local user, admin-group membership, sudoers write, SA in a privileged namespace, CSR approval, AWS role trusting * or another account |
| 8 | DET-13 Abnormal object storage access | Medium | LS-10 | 101130-101131 | T1530, T1619 | 30 object operations by one key in 60 s; anonymous read of a non-public bucket |
| 9 | DET-22 Suspicious outbound network activity | Medium | LS-05 | 101220-101222 | T1071, T1571, T1041, T1572 | lab host to a public IP (not the resolvers, not NTP); shell/C2/mining ports; tunnelling/paste/mining domains |
| 10 | DET-06 Unusual cloud resource creation | High | LS-06, LS-14/15 | 101060-101063, 101065 | T1610, T1611, T1578.002, T1496.001 | privileged/host-access workload outside monitoring/kube-system; workload in kube-system; AWS compute/function/key creation; 20 refused creations in 300 s |
| 11 | DET-23 Suspicious Linux process execution | High | LS-01, LS-02 | 101230-101237 | T1059.004, T1105, T1046, T1070.003, T1685.006 | reverse shells, binaries from /tmp, curl\|sh, history/log wiping, scanners (sudo log + auditd) |
| 12 | DET-21 Monitoring agent disabled | High | LS-12, LS-02, LS-01 | 101210-101214 | T1685, T1685.004 | agent stopped, auditd stopped, audit/logging config written, command stopping a monitoring service |
| 13 | DET-24 Firewall or security group modification | Medium | LS-01, LS-02, LS-06, LS-14/15 | 101240-101248 | T1686, T1686.001 | ufw/iptables/nft changes, NetworkPolicy changes, security group / NACL changes (ingress to a /0 CIDR is High) |
| 14 | DET-09 Container runtime anomalies | High | LS-07 | 101090-101092 | T1609, T1611, T1059.004 | Falco Warning+ (Critical+ is High); interactive shell in a workload container |
| 15 | DET-14 Suspicious access patterns | Medium | LS-10, LS-06, LS-14/15 | 101140-101142 | T1078.004, T1550.001 | workload key or ServiceAccount token used outside the pod network; AWS root user |

DET-A5 (AWS-only enumeration) is `deprecated`, merged into DET-19.

**SIEM alert.** Every alerting rule (level 9-12) reaches the analyst through the monitor
*PFA - Detection rule fired (DET-xx)* (level >= 9 since Sprint 8; e-mail, 2-minute schedule,
10-minute throttle) and the *High severity* monitor (level >= 12). The agent monitor and the
Health dashboard's saved search also follow 101210, now that DET-21 owns the agent-stop event.

## 10. Review of the first five rules

| Finding | Change |
|---|---|
| The Sprint 7 "no organic alert" result covered only about 20 minutes of lab activity after the tests (the lab was shut down at 02:30) | not claimed as a false-positive rate; the Sprint 8 corpus replay (§12) is the measurement |
| Nine Sprint 7 negative cases now end at a DET-14 rule (root user, workload key through the NodePort, ServiceAccount token from the host): the Sprint 7 rule still stays silent, DET-14 rightly fires | expectations record the overlap (`overlap` field in the case); regression 152/152 |
| Refused-attempt rules (DET-07/12/15/16) alert once per event: a scripted burst would be one alert per call | the bursts now also feed DET-19 correlations; DET-14 hands bursts over to DET-19 with `ignore` (§13) |
| DET-12's MinIO rule cannot see the policy body; DET-01 counts per failure family | unchanged, documented as limits (missing telemetry, §15) |

## 11. Threshold tuning

Baselines measured on the 23 hours of real lab telemetry in the index (2026-12-16 to 12-21),
excluding the marked detection tests:

| Rule | Threshold | Baseline (peak) | Margin |
|---|---|---|---|
| DET-01 101010-101012 | 8 failures / 120 s, same source | 15 benign failures in 23 h (PAM, su, the verifier's refused key), at most 4 in any 2 minutes, none on the counted sshd families (5710/5760/5716) | > 2x; not reached by benign activity |
| DET-19 101190 (K8s) | 10 refusals / 60 s, same identity | 4 per identity per minute (verifier probe) | 2.5x |
| DET-19 101191 (MinIO) | 10 refusals / 60 s, same key | 4 per key per minute (a Sprint 7 test key) | 2.5x |
| DET-19 101192 (AWS) | 10 refusals / 300 s, same identity | no benign AWS telemetry (replay = attack data); 300 s = CloudTrail delivery batch | - |
| DET-13 101130 | 30 object operations / 60 s, same key | 5 per key per minute (shop-api traffic CronJob) | 6x |
| DET-06 101065 | 20 refused creations / 300 s, same identity | none benign; the flaws.cloud attackers made 1 323 103 refused RunInstances | - |

Allow-lists derived from the same data: DNS to the configured resolvers 1.1.1.1 / 9.9.9.9
(31 894 of the 31 902 public flows), NTP to public time servers (8 flows), the public bucket
`shop-public-assets`, the approved namespaces `monitoring` / `kube-system` for host access, the
sanctioned test shells (markers `pfa-verify-`, `pfa-alert-test-`), read-only firewall and audit
commands (24 real `ufw status`, 2 `iptables -L`, 23 `auditctl -l`).

## 12. False positives: replay of real lab telemetry

`python scripts/test_detections.py corpus` takes the real events of the lab from the index (K8s
audit, MinIO, Suricata, Falco, sudo, SSH, PAM, auditd canary, ufw, agent lifecycle, application
logs), drops the marked attack simulations, replays them in time order through the full ruleset
(one logtest session per 10 minutes of original time, so correlations are not inflated by
replaying days in minutes) and lists every detection alert they raise.

**Three runs: before tuning, after tuning, and on the final ruleset** (all verdicts below are my review of each alert):

| Run | Ruleset | Events | Engine errors | Detection alerts |
|---|---|---|---|---|
| `detection-corpus-20261221T123539Z` | before tuning | 4 446 | 0 | 6 (DET-16 x4, DET-21, DET-24) |
| `detection-corpus-20261221T125703Z` | after tuning | 4 446 | 0 | 3 (DET-16, DET-21, DET-24) |
| `detection-corpus-20261221T221333Z` | final (after the live runs; DET-14/16/22 changes) | 4 472 | 0 | 3 (DET-16, DET-21, DET-24): the same three events |

The first run's DET-16 alerts were four Terraform-managed Helm upgrades of Falco and Fluent Bit (`fieldManager=terraform-provider-helm`). They led to the expected-activity rule 101168 (level 3, still indexed). A replay at 21:54 (`…T215433Z`) is not kept: it also raised 5 DET-19 alerts, all from the verifier's canary identity `security/logging-probe` during today's live DET-19 scenarios, which the corpus did not yet exclude; the identity is now filtered like the other test markers. An earlier run (`…T123051Z`) is discarded: 3 855 of its replays hit the API rate limit (finding S7), so its "0 alerts" proved nothing.

Result (`reports/raw/detection-corpus-20261221T221333Z.json`): **4472 real events replayed, 0 engine errors, 3 detection alerts** (101162: 1, 101210: 1, 101241: 1).

| Detection alert | Event | Verdict |
|---|---|---|
| DET-24 101241 (2026-12-16, vm-bastion) | `/usr/sbin/iptables -D OUTPUT -p tcp -d 10.10.10.1 --dport 1514 -j DROP` | benign, planned: the Sprint 5 agent-connectivity test removing its own DROP rule. A real firewall change: reported by design |
| DET-21 101210 (2026-12-16, vm-bastion) | `ossec: Agent stopped: 'vm-bastion->any'.` | benign, planned: vm-bastion shut down to free memory (documented false-positive class: planned shutdown) |
| DET-16 101162 (2026-12-20, vm-k3s) | `delete configmaps monitoring/falco-falcoctl by system:admin` | benign, planned: removed during the Sprint 6 Falco upgrade (Terraform/Helm). A delete carries no field manager, so 101168 cannot recognise it: reported by design |

**Result:** no unexplained alert. All three remaining alerts are real, planned operator actions in documented false-positive classes. Over 23 hours of lab telemetry that is **0 alerts for 12 of the 15 detections** and one per planned change for the other three.

Limits: only events that were indexed (level >= 3) can be replayed: auditd `root_cmd` records,
token requests and other level-0 events are not in the corpus; CloudTrail has no benign corpus
(the replay data is attack data).

## 13. Alert storms

| Mechanism | Where | Status |
|---|---|---|
| Correlation instead of one alert per event | DET-01, DET-19, DET-13, DET-06 (8 frequency rules) | verified live: one alert at the threshold event (DET-01 at the 8th SSH failure, DET-19 at the 10th refusal, DET-13 at the 30th write) |
| `ignore` after a **correlation** fires (300 s; 120 s for DET-01) | the 8 frequency rules | **verified live** (2026-12-21): inside the window the correlation stays silent and every underlying event keeps its own alert. 13 K8s refusals stayed 100112, 12 MinIO refusals 100141, 10 AWS refusals 101194, and the 9th SSH failure 5710 |
| `ignore` on a **single-event** rule | none (removed) | **rejected after a live test**: it drops the matching events of the window entirely. 12 MinIO requests gave 1 DET-14 alert, and the other 11 were in neither `alerts.json` nor the index. wazuh-logtest does not apply `ignore`, so only the live run showed this |
| Refusals routed to one place | DET-14 fires on *successful* outside use only; refusals reach 100141 / 100112 / 101194, where DET-19 correlates them | verified live |
| One alert per workload, not per pod | DET-06 excludes controller-created pods | tested |
| Monitor throttle (10 min), one e-mail per window with the 5 latest events | all monitors | verified (Sprints 6-7) |

## 14. Coverage matrix

[detections/coverage-matrix.csv](../detections/coverage-matrix.csv): detections x telemetry
sources, number of alerting rules per source. [detections/attack-coverage.csv](../detections/attack-coverage.csv):
44 techniques: gap 2, planned 6, verified 36. Gaps: T1069 Permission Groups Discovery; T1537 Transfer Data to Cloud Account. The Sprint 1 design of DET-19 named T1069 (Permission Groups Discovery). The built rule detects bursts of refused calls in general, so T1069 is reported as a gap, not claimed.

## 15. Missing telemetry

| Missing | Consequence | Detections |
|---|---|---|
| Live AWS CloudTrail (optional track not activated, DEC-001) | AWS variants run on the replayed flaws.cloud records only | 03, 06, 07, 12, 14, 15, 16, 19, 24 |
| S3 data events / server access logs (LS-18), VPC flow logs | no object-level or network AWS variant | 13, 22 |
| MinIO policy body; client address behind the NodePort (SNAT 10.42.0.1) | every policy change reviewed; external clients not told apart | 12, 14, 19 |
| auditd for unprivileged users (root_cmd is euid 0 only); hex-encoded EXECVE arguments | user-level malware and complex command lines are invisible to the audit rules | 23, 24 |
| auditd and other level-0 events not indexed (archives off) | no baseline, no corpus replay for them | 03, 21, 23 |
| Host / hypervisor egress firewall logs; CoreDNS query log (LS-08) | blocked egress is seen only by Suricata; the pod behind a DNS query is unknown | 22 |
| Falco stable ruleset only; no K8s audit plugin | sandbox/incubating behaviours not covered | 09 |
| Geolocation / threat intelligence (LS-16) | no impossible-travel or bad-IP patterns | 14, 18 |

## 16. Regression tests

- `test_detections.py logtest`: 152 cases over the 15 detections, every alerting rule exercised
  by a positive case, every negative case checks the benign rule it falls to; run after every rule
  change (it found the 9 cross-detection overlaps of §10).
- `test_detections.py deployed`: every rule loaded, no load warning.
- `pytest tests/detections`: offline consistency (status vs evidence, variants vs XML, fixture
  hygiene, the Sprint 7/8 attribute lists).
- Runner hardening: the manager API allows 300 requests per minute and answers HTTP 429 above it,
  which earlier runs misread as "no rule"; calls are now paced to 270 per minute, engine errors
  are reported as ERROR (retried, never counted), and correlation cases slower than their window
  are INCONCLUSIVE.

## 17. Sprint 8 findings

| # | Finding | Fix |
|---|---|---|
| S1 | Wazuh's AWS error rules only see listed event names: the real flaws.cloud enumeration (CreateLogStream, GetFunction, AssumeRole, GetRestApis...) stayed at level 0 | DET-19 context rule 101194 on every refused CloudTrail call |
| S2 | IAM trust policies are JSON strings inside the record: escaped quotes and literal `\n`, so `\s*` regexes never matched | regexes accept escaped whitespace |
| S3 | Real security groups open SSH to `7.240.82.247/0`: a `0.0.0.0/0` pattern misses it | any CIDR with prefix /0 |
| S4 | Anonymous MinIO requests carry no `accessKey` field (absent, not empty) | matched by the key's absence in the raw record |
| S5 | `gpasswd` / `usermod` use generic rules 2946/2960 as well as the sudo-specific 2947/2961 | all four parents |
| S6 | `ignore` is not applied by wazuh-logtest | storm control documented as configured, not verified |
| S7 | Manager API rate limit (300/min, HTTP 429) | runner pacing and ERROR verdict |
| S8 | Vulnerability feed rewrote 15 GB at every manager start: the Docker disk grew from 55 to 149 GB, C: filled up, the update starved the manager | ruleset reload instead of restart (siem-deployment.md defects 13-14); vhdx compacted 149.3 to 46.1 GB (fstrim + elevated Optimize-VHD). A re-enable test grew it again to 98 GB in 11 min without the update finishing, so the feed stays disabled on this host |
| S9 | Lab VMs "Running" but unreachable after the host restart (ARP incomplete) | root cause found once elevation worked: Hyper-V had frozen, then stopped, the VMs because the host disk was full (adapters were connected to `pfa-lab` all along). Fixed by freeing the disk (S8) and restarting the VMs |
| S10 | `ignore` on a single-event rule drops the events of its window (live: 12 requests gave 1 alert, 11 events lost from `alerts.json` and the index); on a correlation it only suppresses the repeat | `ignore` kept on the 8 correlations, removed from DET-14 and DET-22 |
| S11 | Stopping the Wazuh agent loses what it has not shipped yet: the sudo lines and audit records written in the second before `systemctl stop wazuh-agent` never reached the SIEM, because the agent resumes from "now" | documented as DET-21's reason to exist; the DET-21 live test pauses 30 s before stopping the agent and checks the sudo rule with a harmless `systemctl kill -s SIGCONT` |
| S12 | DET-14 fired on refused requests too, swallowing the events DET-19 needs to count | DET-14's MinIO rule fires on successful use only (a key that works); refusals are enumeration (DET-19) |
