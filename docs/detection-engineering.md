# Detection engineering (Sprint 7)

Five detections, built as code, deployed in the SIEM (Wazuh 4.14.11) and proven with real events: every alerting rule fires on its positive tests and stays silent on look-alike benign events, both through Wazuh's own rule engine (`wazuh-logtest`) and end to end in the running SIEM.

| | Result (2026-12-21) |
|---|---|
| Detections validated | **5**: DET-01, DET-07, DET-12, DET-15, DET-16 (29 alerting Wazuh rules + 4 expected-activity rules at level 0) |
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
