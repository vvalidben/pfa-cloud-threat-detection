# Cloud Logging and Audit Configuration

> **Sprint 4 deliverable.** Version 1.0, 2026-12-15.
> **Verification status: NOT VERIFIED.** All logging is configured as code and statically validated. **No event has been observed yet**, because the lab is not deployed (Hyper-V role not installed, B6) and the AWS track is not activated (DEC-001). Logging must not be described as operational until `scripts/verify-cloud-logging.py` reports `VERIFIED` (§9).
> Related: [architecture.md §6](architecture.md#6-log-collection-and-processing-l2--l3), [cloud-infrastructure.md](cloud-infrastructure.md), [lab-resource-inventory.md](lab-resource-inventory.md), [log-source-matrix.csv](log-source-matrix.csv).

---

## 1. Sprint tasks → implementation

| # | Task | Local lab (mandatory) | AWS track (optional) |
|---|---|---|---|
| 1 | Native cloud audit logging | **Kubernetes API audit log** (k3s, policy `config/collectors/k8s-audit/policy.yaml`) = the cluster's CloudTrail | **CloudTrail** multi-region trail, management events, log file validation |
| 2 | API activity monitoring | K8s audit: every API call at `Metadata` or more, including 403s | CloudTrail management events, **read and write** (advanced event selector) |
| 3 | IAM activity logging | K8s RBAC changes at `RequestResponse`; Linux identity/sudo changes (auditd keys `identity`, `privilege`, `identity_tools`); SSH logins (journald/auth) | IAM is a global service → captured by the **multi-region** trail (delivered under `us-east-1`) |
| 4 | Storage access logging | **MinIO audit webhook** (every S3/admin call) → Fluent Bit → `/var/log/pfa/minio-audit.json`. Configured, deployed with MinIO (workload sprint) | **S3 server access logs** for lab-data (free) → `s3-access-logs/lab-data/`; optional **CloudTrail data events** for lab-data only (`lab_data_s3_data_events`, off by default, billed) |
| 5 | Network flow logs | **Suricata EVE `flow` records** on vm-web, fed by Hyper-V **port mirroring** of bastion + k3s; **ufw `[UFW BLOCK]`** logs on every VM | **Not applicable:** the AWS track has no VPC and no compute (DEC-001), so there are no flows to log |
| 6 | Private encrypted log storage | Root-only files (k3s audit 0600, auditd 0600/0640, `/var/log/pfa` 0750); k3s **Secrets encrypted at rest**; laptop disk encryption via BitLocker recommended (§6) | Private bucket: SSE-S3, Block Public Access 4/4 + account-wide, `BucketOwnerEnforced`, TLS-only policy, log-file integrity digests |
| 7 | Low-privilege test identities | Linux `pfa-probe` (key-only, **no sudo**); K8s SA `security/logging-probe` (may read ONE ConfigMap) | IAM user `/lab/probes/logging-probe` (self-read, one bucket location, `canary/*` objects only; permission boundary) |
| 8 | Log retention | K8s audit 7 d / 5 × 100 MB; auditd 5 × 50 MB rotated; journald 7 d / 300 MB; `/var/log/pfa` 3 d | Trail bucket lifecycle 7 d (CloudTrail logs **and** access logs); CloudTrail event history 90 d (AWS default, free) |
| 9 | Verify event generation | `scripts/verify-cloud-logging.py --target local` | `scripts/verify-cloud-logging.py --target aws` |
| 10 | Formats and delivery delays | §4, §5 | §4, §5 |

---

## 2. Where the configuration lives

| Source | Configuration (versioned) | Deployed by |
|---|---|---|
| K8s API audit (LS-06) | `config/collectors/k8s-audit/policy.yaml`, `k3s-config.yaml` (audit flags, rotation, `secrets-encryption`) | `infra/ansible/roles/k3s` (pinned k3s v1.36.6+k3s1, SHA-256 verified binary) |
| Linux audit (LS-02) | `config/collectors/auditd/50-pfa.rules.j2` (+ `inventory/host_vars/vm-bastion.yml`) | `infra/ansible/roles/audit_logging` |
| journald / auth (LS-01) | `config/collectors/journald/50-pfa.conf` | `roles/audit_logging` |
| Normalised collector files (`/var/log/pfa`) | `config/collectors/logrotate/pfa-json` | `roles/audit_logging` |
| Guest firewall blocks (LS-19) | `ufw logging low` in cloud-init | Terraform `modules/hyperv-vm` |
| Network flows (LS-05) | HOME_NET, `lab0`, community-id, flow check | `infra/ansible/roles/network_flow_logging` + Terraform port mirroring |
| MinIO audit (LS-10) | `config/collectors/minio/audit-webhook.env` | MinIO StatefulSet (workload sprint) |
| CloudTrail (LS-14) | `modules/aws-audit-trail` (advanced selectors, validation, lifecycle) | Terraform `envs/aws` |
| S3 access logs (LS-18) | `modules/aws-lab-data` (`aws_s3_bucket_logging`) + trail bucket policy | Terraform `envs/aws` |
| Test identities | `modules/hyperv-vm` (`pfa-probe`), `modules/k8s-baseline/rbac.tf` (`logging-probe`), `modules/aws-iam-baseline` (`logging-probe`) | Terraform |

Ansible entry point (WSL, build mode): `ansible-playbook -i infra/ansible/inventory/hosts.yml infra/ansible/logging.yml`. The playbook first **asserts every target is in `tests/attack-scenarios/allowlist.yml`**.

---

## 3. Audit policy decisions

| Decision | Why |
|---|---|
| K8s: `secrets`, `configmaps`, `serviceaccounts/token` logged at **Metadata only** | Secret values must never reach a log (SC-22); who, what and when is enough for DET-08 |
| K8s: RBAC writes at `RequestResponse`, workload writes at `Request` | The body shows `privileged`, `hostPath` and `roleRef` (DET-06, DET-07, DET-11, DET-16) |
| K8s: everything else at `Metadata`, including reads and 403s | Enumeration (DET-19) and cross-namespace reads (DET-08) are visible |
| K8s: health probes, leases, events and control-plane reads at `None` | Volume control |
| Audit log read by the **host** Wazuh agent, not in-cluster | Survives deletion of in-cluster collectors (SC-51, TM-07) |
| auditd: identity, privilege, SSH keys, credential reads, log tampering, root commands by real users, kernel modules | Maps to DET-03, DET-04, DET-11, DET-16 and T1070.002 |
| auditd not made immutable (`-e 2`) | Ansible must be able to update the rules; tampering with `/etc/audit/` is itself audited (`audit_config`) |
| CloudTrail **multi-region** | IAM/STS events are only delivered to multi-region trails or trails in us-east-1 |
| CloudTrail data events **off** by default | Billed per event; S3 server access logs give free (but slower) storage-access visibility |

---

## 4. Event formats

> The examples below are **illustrative**: built from the documented formats with lab identifiers. They are **not** captured from this lab (nothing is deployed yet). Field names are what the detections rely on.

### 4.1 Kubernetes API audit (`/var/lib/rancher/k3s/server/logs/audit.log`, one JSON object per line)

```json
{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","auditID":"<uuid>","stage":"ResponseComplete",
 "requestURI":"/api/v1/namespaces/security/secrets","verb":"list",
 "user":{"username":"system:serviceaccount:security:logging-probe","groups":["system:serviceaccounts","..."]},
 "sourceIPs":["10.10.10.1"],"userAgent":"kubectl/v1.36 ...",
 "objectRef":{"resource":"secrets","namespace":"security","apiVersion":"v1"},
 "responseStatus":{"metadata":{},"status":"Failure","reason":"Forbidden","code":403},
 "requestReceivedTimestamp":"2026-12-16T09:00:00.000000Z","stageTimestamp":"2026-12-16T09:00:00.004000Z"}
```
Key fields: `user.username`, `verb`, `objectRef.{resource,subresource,namespace,name}`, `responseStatus.code`, `sourceIPs`, `requestObject` (Request level only).

### 4.2 Linux audit (`/var/log/audit/audit.log`, key-value records grouped by event id)

```
type=SYSCALL msg=audit(1765875600.123:4567): arch=c000003e syscall=257 success=yes exit=3 ... auid=1001 uid=1001 comm="cat" exe="/usr/bin/cat" key="pfa_canary"
type=PATH msg=audit(1765875600.123:4567): item=0 name="/etc/pfa/audit-canary" ...
```
Key fields: `key`, `auid` (original login user, survives `sudo`), `uid`, `exe`, `comm`, `name`. `ausearch -i` resolves the ids to names.

### 4.3 journald / auth (sshd, sudo)

```
Dec 16 09:00:00 vm-bastion sshd[1234]: Accepted publickey for pfa-probe from 10.10.10.1 port 50000 ssh2: ED25519 SHA256:...
Dec 16 09:00:02 vm-bastion sshd[1260]: Connection closed by authenticating user pfa-probe 10.10.10.1 port 50002 [preauth]
```

### 4.4 Guest firewall block (kernel log)

```
kernel: [UFW BLOCK] IN=lab0 OUT= MAC=... SRC=10.10.10.1 DST=10.10.10.20 LEN=60 ... PROTO=TCP SPT=51515 DPT=2323 WINDOW=64240 SYN URGP=0
```

### 4.5 Suricata EVE flow (`/var/log/suricata/eve.json`)

```json
{"timestamp":"2026-12-16T09:01:05.000000+0000","flow_id":123,"in_iface":"lab0","event_type":"flow",
 "src_ip":"10.10.10.1","src_port":51515,"dest_ip":"10.10.10.20","dest_port":2323,"proto":"TCP","community_id":"1:...",
 "flow":{"pkts_toserver":2,"pkts_toclient":0,"bytes_toserver":120,"bytes_toclient":0,"start":"...","end":"...","age":0,"state":"new","reason":"timeout","alerted":false}}
```

### 4.6 MinIO audit (`/var/log/pfa/minio-audit.json` after Fluent Bit)

```json
{"version":"1","time":"2026-12-16T09:02:00Z","trigger":"incoming",
 "api":{"name":"GetObject","bucket":"shop-invoices","object":"inv-0001.pdf","status":"OK","statusCode":200,"rx":0,"tx":2048},
 "remotehost":"10.10.10.66","requestID":"...","userAgent":"MinIO (linux; amd64) minio-go/...","accessKey":"<access key id>"}
```
The exact field set depends on the MinIO build. Spike **SP-3** confirms that `accessKey` and `remotehost` are present (needed by DET-13/14).

### 4.7 CloudTrail (`s3://pfa-lab-trail-<acct>/AWSLogs/<acct>/CloudTrail/<region>/YYYY/MM/DD/*.json.gz`)

```json
{"Records":[{"eventVersion":"1.11","userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::<acct>:user/lab/probes/logging-probe","userName":"logging-probe"},
 "eventTime":"2026-12-16T09:03:00Z","eventSource":"iam.amazonaws.com","eventName":"ListUsers","awsRegion":"us-east-1",
 "sourceIPAddress":"<public IP>","userAgent":"aws-cli/2.x ... app/pfa-verify-<run>","errorCode":"AccessDenied",
 "errorMessage":"User: ... is not authorized to perform: iam:ListUsers ...","readOnly":true,"eventType":"AwsApiCall",
 "managementEvent":true,"recipientAccountId":"<acct>","eventCategory":"Management"}]}
```
Integrity digests: `AWSLogs/<acct>/CloudTrail-Digest/...`. IAM (global) events appear under the **us-east-1** prefix.

### 4.8 S3 server access log (`s3-access-logs/lab-data/<date-time>-<id>`, space-delimited text)

`bucket-owner bucket [time] remote-ip requester request-id operation key "request-uri" http-status error-code bytes-sent object-size total-time turn-around-time "referer" "user-agent" version-id host-id sig-version cipher auth-type host tls-version ...`
For example, operation `REST.PUT.OBJECT` with key `canary/<run>.txt`.

---

## 5. Delivery delays

| Source | Expected delay (source → durable storage) | Basis | Measured |
|---|---|---|---|
| journald / auth, auditd | sub-second | written synchronously by the kernel / daemon | **≤ 0.2 s** (first poll), 2026-12-16 |
| K8s API audit (log backend) | sub-second | `--audit-log-mode` default `blocking` for the log backend | **≤ 1 s**, 2026-12-16 |
| ufw block log | sub-second | kernel log | **≤ 0.2 s** (first poll), 2026-12-16 |
| Suricata flow record | **after the flow ends or times out**: about a minute for an unanswered SYN with default flow timeouts | Suricata flow-timeouts | **62 s and 72 s** (two runs, 10 s polling), 2026-12-16 |
| MinIO audit webhook | seconds (asynchronous queue) | webhook target with queue | not yet (SP-3) |
| CloudTrail → S3 | **average of about 5 minutes, not guaranteed** | AWS documentation | not yet |
| CloudTrail → `LookupEvents` (event history) | minutes | not specified precisely by AWS; measured by the script | not yet |
| S3 server access logs | **best effort; most records within a few hours** | AWS documentation | not yet |
| (later) Wazuh aws-s3 polling | + polling interval (5 min planned) | architecture §6.1 | — |

`scripts/verify-cloud-logging.py` records the observed delay of every generated event (`delay_s`). Measured values replace the "not yet" column after the first successful run, and feed the MTTD discussion (AL-03).

---

## 6. Private and encrypted storage

| Location | Protection |
|---|---|
| `/var/lib/rancher/k3s/server/logs/audit.log` | 0600 root, directory 0700; host disk only |
| `/var/log/audit/` | 0600/0640 root (`log_group = root`) |
| `/var/log/pfa/` | 0750 root, files 0640 |
| k3s datastore | **Secrets encrypted at rest** (`secrets-encryption: true`) |
| VM disks (`C:\pfa-lab\vms`) | Host NTFS; **enable BitLocker on the laptop** for at-rest encryption of VMs and logs (not changed by this project: an OS-level decision for the student) |
| Transport to the SIEM (next sprint) | Wazuh agent channel AES (SC-50) |
| AWS trail bucket | SSE-S3 (AES-256), Block Public Access (bucket + account), `BucketOwnerEnforced`, TLS-only policy, lifecycle 7 d, CloudTrail log file validation (SHA-256 digests) |

---

## 7. Low-privilege test identities

| Identity | Where | Can | Cannot (generates "denied" test events) | Credential |
|---|---|---|---|---|
| `pfa-probe` | lab VMs (not the attacker) | log in with its own key; read `/etc/pfa/audit-canary`; write to syslog | `sudo` (not in sudoers); logging in with any other key → logged failed authentication | `~/.ssh/pfa_lab_probe_ed25519` (separate from the admin key) |
| `security/logging-probe` | Kubernetes | `get` the ConfigMap `audit-canary` | anything else, e.g. `list secrets` → 403 | short-lived token (10 min) issued per run |
| `/lab/probes/logging-probe` | AWS | `iam:GetUser` (self), `sts:GetCallerIdentity`, `s3:GetBucketLocation`/`ListBucket` on lab-data, `canary/*` objects | e.g. `iam:ListUsers` → AccessDenied | per-session access key from the CLI, deleted at session end |

These identities generate only **benign** events. They are not attack simulations, and they touch only allow-listed lab resources.

---

## 8. Retention summary

| Data | Retention | Configured in |
|---|---|---|
| K8s API audit log | 7 days, max 5 backups × 100 MB | `k3s-config.yaml` |
| auditd | 5 files × 50 MB, rotate | `roles/audit_logging` |
| journald | 7 days or 300 MB | `journald/50-pfa.conf` |
| `/var/log/pfa/*.json` | 3 days, compressed | `logrotate/pfa-json` |
| Suricata `eve.json` | Ubuntu package logrotate (daily) | package default |
| CloudTrail logs + S3 access logs | 7 days (S3 lifecycle) | `modules/aws-audit-trail` |
| CloudTrail event history | 90 days (AWS, not configurable) | — |
| Wazuh indexer (next sprint) | alerts 7 days, archives 3 days | architecture §6.2 |

---

## 9. Verification procedure

```powershell
# local lab (after apply + Ansible)
.\scripts\verify-cloud-logging.ps1 --target local
# AWS track (after the explicit go): admin = PfaLabAdmin session, probe = per-session key
.\scripts\verify-cloud-logging.ps1 --target aws --aws-admin-profile pfa-admin --aws-probe-profile pfa-probe
```

What the script does:
- **Status:** auditd active with the PFA rules; ufw logging on; k3s active and audit log present; Suricata active. AWS: trail logging, no delivery error, multi-region, log validation, management selector, access logging configured.
- **Storage:** file permissions, local retention, audit rotation, Secrets encryption. AWS: SSE, Block Public Access (bucket and account), TLS-only policy, lifecycle, ownership.
- **Generate benign events** (unique run id):
  - probe SSH login, `logger` marker, canary read, and a failed SSH key authentication for the probe (a refused `sudo -n` is *not* logged when no password can be read, observed on 2026-12-16);
  - a TCP connection to a closed port on vm-web, from a **random per-run source port**, so ufw and Suricata records left by earlier runs can never satisfy the check;
  - the K8s probe reading the canary (200) and listing secrets (403);
  - AWS probe `GetUser`, denied `ListUsers`, `GetBucketLocation`, and a `canary/` object.
- **Find them:** in journald, auditd (`ausearch --input-logs -k pfa_canary`; without `--input-logs` a non-interactive SSH session reads stdin and finds nothing), the ufw kernel log, Suricata flows, the K8s audit log, and CloudTrail `LookupEvents` (us-east-1 for IAM, eu-west-3 for S3). It also downloads and parses the delivered CloudTrail `.json.gz`. Each delay is recorded.
- **Verdict:**
  - `VERIFIED` only if every generated event was found;
  - `NOT VERIFIED` if anything could not be checked (exit 2);
  - `FAILED` if a check failed (exit 1).

  Evidence goes to `reports/raw/` (git-ignored). The parsers are unit-tested in `tests/tooling/test_verify_cloud_logging.py`.

S3 server access logs are best-effort and slow, so they are reported as `NOT_VERIFIED` within a run and must be re-checked hours later for the run's `canary/<run>.txt` key.

### 9.1 Current status (2026-12-16)

| Target | Result | Reason |
|---|---|---|
| Local lab: Linux hosts + network (bastion, web, k3s) | **VERIFIED** | Generated events found in journald, the auth log, auditd, the ufw kernel log and Suricata EVE flows |
| Local lab: Kubernetes API audit | **VERIFIED** | After `envs/k8s-baseline` was applied (approved 2026-12-16): the probe's allowed ConfigMap read (200) and denied secrets list (403) found in the API audit log within 1 s; RBAC behaves as designed |
| AWS track | **NOT VERIFIED** | Not activated (no account, no explicit go; DEC-001) |

Runs on 2026-12-16:
- 10:29 UTC, before k8s-baseline: `NOT VERIFIED` (exit 2), 21 PASS, 1 NOT_VERIFIED (K8s probe).
- **10:34 UTC, after k8s-baseline: `VERDICT: VERIFIED: every generated test event was found` (exit 0), 23 PASS, 0 FAIL, 0 NOT_VERIFIED.** Evidence: `reports/raw/logging-verification-20261216T103428Z.json` (git-ignored).

**Therefore logging is verified as operational for the local lab (Linux hosts, network, Kubernetes API). The AWS track is not activated, so no claim is made for it.** The MinIO audit webhook (LS-10) is configured but deployed only with MinIO in the workload sprint, so it is not covered by this verdict either.

Defects found and fixed by the first real runs (each was invisible to static checks):

| # | Symptom | Root cause | Fix |
|---|---|---|---|
| 1 | Suricata failed `suricata -T` | Suricata 7 refuses an empty rule set; `suricata-update` belongs to the detection sprint | Local canary rule file `/etc/suricata/rules/pfa-local.rules` (sid 9000001, ICMP from .66) |
| 2 | Kubeconfig copy failed on the control node | `/root/.kube` missing in WSL | Role creates the directory (0700) first |
| 3 | **Only part of the auditd rules loaded** (canary and tampering rules missing) | `-w /home/devops/.ssh/`: user not created yet → `auditctl` aborts the rest of the file | Role renders only watches whose parent exists, reports skipped ones, and **fails if the last rule is not loaded** |
| 4 | Verifier: "auditd rules missing" although loaded | Grep for `key=pfa_canary`, but watches are listed as `-k pfa_canary` | Grep fixed |
| 5 | Verifier: canary read not found although logged | `ausearch` reads **stdin** when there is no TTY (SSH) | `--input-logs`; result scoped to this run (epoch ≥ start) and to the probe uid |
| 6 | Verifier: Suricata flow "found" in 0 s (impossible) | Matched flows of earlier runs (fixed port 2323) | Random per-run source port in the ufw and Suricata checks |

Defect 6 was a **false positive**. It shows why every check must be scoped to its own run.

What has also been verified statically:
- `terraform validate` and `plan` on all roots (lab 22, k8s-baseline 34, aws 42 resources, with and without data events);
- `ansible-lint` (production profile, 0 failures) and `ansible-playbook --syntax-check`;
- yamllint;
- 56 unit tests.
