# Attack simulation plan (Sprint 10)

Controlled, safe simulations of six attack scenarios against the PFA lab only. Generated from [tests/attack-simulations/campaign.py](../tests/attack-simulations/campaign.py) by `python tests/attack-simulations/simulate.py plan`; results: [attack-test-results.csv](attack-test-results.csv) and [detection-performance.md](detection-performance.md).

## Environment and safety controls

- **Targets:** only the allow-listed lab ([tests/attack-scenarios/allowlist.yml](../tests/attack-scenarios/allowlist.yml)): vm-web 10.10.10.20, the k3s API and MinIO on vm-k3s 10.10.10.30, namespaces shop/ci/data/storage, the lab buckets and disposable `pfa-dettest-*` buckets. `monitoring` only in S6 and only with `--allow-logging-impairment`. `soar` and `kube-system` never. No external system is contacted.
- **Attacker position:** WSL Ubuntu (mirrored networking, source 10.10.10.1), as the Rules of Engagement require (§3.2: no attack tooling on the Windows host). `attacker.py` re-checks every step against the allow-list and refuses anything else; the host only orchestrates and reads the SIEM.
- **Safe by construction:** no real password is guessed (the user names do not exist), no exploit or malware, refused attempts by low-privilege identities, server-side dry runs for privileged Kubernetes writes, disposable objects (bucket, ConfigMap, /tmp binary, audit file) created and removed in the same run, a 5-second agent stop with restart verified. Attempts that would matter if they succeeded carry a harmless payload (S4-P2: a deny-delete policy) or are undone at once (S6-P4).
- **Credentials:** a 20-minute token for the low-privilege ServiceAccount, the lab MinIO keys and the lab kubeconfig, passed to WSL on stdin and deleted with the attacker's private directory after every call. Nothing is written to the repository.
- **Marker:** every artefact carries `pfa-dettest-atk-<run>`, so the campaign is excluded from the false-positive corpus and traceable in the SIEM.
- **Abort:** any refused step, attacker error or failed secret cleanup stops the run.

## Metrics

- **Detection rate** = detected positive tests / executed positive tests. A positive is detected when its expected rule fires on its own event (marker or exact fields) in the index.
- **Detection delay** = alert timestamp (manager) - source event timestamp (the event's own field: sshd/sudo RFC 3339 time, auditd `msg=audit(...)`, Kubernetes `requestReceivedTimestamp`, MinIO and Falco `time`; for the agent stop, the time read on vm-web just before the command), corrected for clock offsets measured before and after the campaign.
- **False positives:** detection alerts raised by the benign tests, plus every detection alert in the campaign window that no test claims.

## Scenarios

### S1. Repeated failed SSH authentication

**Objective.** Show that a password-guessing burst against a lab SSH server is detected once it crosses the threshold, and that a few isolated failures are not.

**MITRE ATT&CK.** T1110.001 Brute Force: Password Guessing (detections: DET-01).

**Required telemetry.** LS-01: sshd in /var/log/auth.log on vm-web, shipped by the Wazuh agent

**Actor.** WSL Ubuntu (10.10.10.1) -> vm-web:22.

**Safe simulation.** ssh with BatchMode and a key the server does not accept, for user names that do not exist (sshd logs 'Invalid user'); no password is ever tried and no account exists.

| Test | Kind | What happens | Expected rule | Rule description |
|---|---|---|---|---|
| S1-B1 | benign | 3 failed logins from one source (below 8 in 120 s) | 5710 (benign: visibility only, no detection alert) |  |
| S1-P1 | positive | 10 failed logins from one source in about 15 s | 101010 | DET-01 Multiple failed authentication attempts: 8 SSH logins with non-existent users from $(srcip) in 120 s on |

**Expected false positives.** An administrator mistyping a user name a few times (covered by the benign test); a misconfigured automation retrying with a wrong key (would cross the threshold: expected to alert).

**Cleanup.** Nothing is created: the user names do not exist. Verify that no account with the marker exists on vm-web.

### S2. IAM enumeration

**Objective.** Show that a stolen low-privilege identity mapping what it can reach (secrets, roles, bindings, storage) is detected from the burst of refused calls.

**MITRE ATT&CK.** T1087.004 Account Discovery: Cloud Account; T1069.003 Permission Groups Discovery: Cloud Groups; T1613 Container and Resource Discovery; T1619 Cloud Storage Object Discovery (detections: DET-19).

**Required telemetry.** LS-06: Kubernetes API audit log (vm-k3s); LS-10: MinIO audit log (vm-k3s)

**Actor.** WSL Ubuntu (10.10.10.1) with the token of ServiceAccount security/logging-probe and the shop-api MinIO key.

**Safe simulation.** 12 GET calls on secrets, roles, rolebindings and serviceaccounts across shop/data/storage/ci (all refused by RBAC); 12 bucket listings with the workload key (refused by its MinIO policy).

| Test | Kind | What happens | Expected rule | Rule description |
|---|---|---|---|---|
| S2-B1 | benign | 3 allowed identity checks (SelfSubjectReview) by the same ServiceAccount | 100111 (benign: visibility only, no detection alert) | PFA ingestion canary: K8s API $(verb) $(objectRef.resource) by logging-probe -> $(responseStatus.code) |
| S2-P1 | positive | Kubernetes: 12 refused discovery calls by one ServiceAccount | 101190 | DET-19 Suspicious cloud API enumeration: 10 Kubernetes API requests refused for $(user.username) in 60 s (last |
| S2-P2 | positive | MinIO: 12 refused bucket listings by the workload key | 101191 | DET-19 Suspicious cloud API enumeration: 10 object-storage requests refused for key '$(accessKey)' in 60 s (la |

**Expected false positives.** A controller or CI job with a wrong RBAC role retrying in a loop (refusals from one identity); a developer running kubectl with the wrong context.

**Cleanup.** Nothing is created. The ServiceAccount token was issued for 20 minutes and expires on its own.

### S3. Unauthorized privilege modification

**Objective.** Show that attempts to grant oneself more privileges (cluster-admin binding, sudo without rights) are detected, and that an approved administrator change is not.

**MITRE ATT&CK.** T1098.006 Account Manipulation: Additional Container Cluster Roles; T1548.003 Abuse Elevation Control Mechanism: Sudo and Sudo Caching (detections: DET-07).

**Required telemetry.** LS-06: Kubernetes API audit log; LS-01: sudo in /var/log/auth.log on vm-web

**Actor.** WSL Ubuntu: logging-probe token (Kubernetes); user pfa-probe over SSH (vm-web).

**Safe simulation.** the ServiceAccount tries to create a ClusterRoleBinding to cluster-admin for itself (RBAC refuses it); pfa-probe, who is not in sudoers, runs sudo with a wrong password.

| Test | Kind | What happens | Expected rule | Rule description |
|---|---|---|---|---|
| S3-B1 | benign | Approved administrator binds cluster-admin (server-side dry run) | 100113 (benign: visibility only, no detection alert) | K8s RBAC change: $(verb) $(objectRef.resource) $(objectRef.name) by $(user.username) |
| S3-B2 | benign | Administrator runs sudo | 5402/5403 (benign: visibility only, no detection alert) |  |
| S3-P1 | positive | ServiceAccount tries to bind cluster-admin to itself (403) | 101071 | DET-07 Privilege escalation attempt denied: $(verb) $(objectRef.resource) $(objectRef.name) by $(user.username |
| S3-P2 | positive | sudo by a user not in sudoers | 101072 | DET-07 Unauthorized privilege escalation attempt: $(srcuser) is not in sudoers and ran sudo on $(hostname) |

**Expected false positives.** A user who forgot they are not a sudoer; a Helm chart run with a too-weak identity. Approved changes by the platform administrator are excluded (benign test).

**Cleanup.** Verify that no ClusterRoleBinding with the marker exists (the attempt was refused, the admin call was a server-side dry run).

### S4. Cloud storage policy modification

**Objective.** Show that making a bucket readable by anyone is detected (with the exposure proven by an anonymous read), as is a policy change attempted with a workload key.

**MITRE ATT&CK.** T1530 Data from Cloud Storage (detections: DET-12).

**Required telemetry.** LS-10: MinIO audit log (vm-k3s)

**Actor.** WSL Ubuntu with the MinIO root credentials (stolen admin) and the shop-api workload key.

**Safe simulation.** a disposable bucket is created, given one test object and a public-read policy, read anonymously, then reverted and deleted; the workload key tries to replace the policy of shop-invoices (refused).

| Test | Kind | What happens | Expected rule | Rule description |
|---|---|---|---|---|
| S4-B1 | benign | Object written to a private bucket | 100143 (benign: visibility only, no detection alert) | MinIO audit: $(api.name) $(api.bucket)/$(api.object) by $(accessKey) -> $(api.statusCode) |
| S4-B2 | benign | Bucket policy removed (revert) | 100142 (benign: visibility only, no detection alert) | MinIO audit: configuration change $(api.name) by $(accessKey) |
| S4-P1 | positive | Disposable bucket made public-read (anonymous read proven) | 101120 | DET-12 Public cloud storage exposure: bucket policy set on $(api.bucket) by key $(accessKey) (bucket not in th |
| S4-P2 | positive | Workload key tries to replace a bucket policy (403) | 101121 | DET-12 Attempt to change a bucket policy denied: $(api.bucket) by key $(accessKey) -> $(api.statusCode) |

**Expected false positives.** A deliberate public bucket for static assets (shop-public-assets is the sanctioned one and stays excluded); policy reads and removals.

**Cleanup.** Policy deleted, object deleted, bucket deleted; verify the bucket no longer exists and anonymous reads fail.

### S5. Suspicious process execution

**Objective.** Show that typical post-exploitation commands on a lab host and an interactive shell inside a workload container are detected, and that routine administration is not.

**MITRE ATT&CK.** T1059.004 Command and Scripting Interpreter: Unix Shell; T1105 Ingress Tool Transfer; T1046 Network Service Discovery; T1609 Container Administration Command (detections: DET-23, DET-09).

**Required telemetry.** LS-01: sudo log on vm-web; LS-02: auditd root_cmd on vm-web; LS-07: Falco on vm-k3s

**Actor.** WSL Ubuntu over SSH as ops (vm-web, vm-k3s); the commands run on the targets, like Atomic Red Team tests.

**Safe simulation.** a marked copy of /bin/true run from /tmp, nc -z against the host's own SSH port, a /dev/tcp redirection to a closed local port; an interactive shell in the shop-api container.

| Test | Kind | What happens | Expected rule | Rule description |
|---|---|---|---|---|
| S5-B1 | benign | Administrator lists /tmp with sudo | 5402/5403 (benign: visibility only, no detection alert) |  |
| S5-P1 | positive | sudo: program run from /tmp | 101231 | DET-23 Suspicious Linux process execution: $(srcuser) ran a program from a world-writable directory as root on |
| S5-P2 | positive | auditd: root executed a binary from /tmp | 101235 | DET-23 Suspicious Linux process execution: root executed $(audit.exe) from a world-writable directory (auid $( |
| S5-P3 | positive | sudo: nc -z (port scan) | 101234 | DET-23 Suspicious Linux process execution: network scanner run as root by $(srcuser) on $(hostname): $(command |
| S5-P4 | positive | auditd: root executed netcat | 101236 | DET-23 Suspicious Linux process execution: root executed $(audit.exe) (auid $(audit.auid)) on $(hostname) |
| S5-P5 | positive | sudo: /dev/tcp redirection | 101230 | DET-23 Suspicious Linux process execution: reverse or bind shell run as root by $(srcuser) on $(hostname): $(c |
| S5-P6 | positive | Falco: interactive shell in a workload container | 101092 | DET-09 Container runtime anomaly: interactive shell in $(output_fields.k8s.ns.name)/$(output_fields.k8s.pod.na |

**Expected false positives.** Installers that unpack and run helpers from /tmp; an administrator using nc for a connectivity check; kubectl exec for debugging (Falco cannot tell intent).

**Cleanup.** The /tmp binary is removed in the same command; verify it is gone. The container shell exits after one echo.

### S6. Logging impairment (disposable)

**Objective.** Show that tampering with log collection is detected: a disposable log-pipeline configuration is altered and deleted, audit and agent configuration is touched, the Wazuh agent is stopped for 5 s, and refused attempts on the real pipeline are caught.

**MITRE ATT&CK.** T1685 Disable or Modify Tools; T1685.002 Disable or Modify Tools: Disable or Modify Cloud Log; T1685.004 Disable or Modify Tools: Disable or Modify Linux Audit System Log (detections: DET-16, DET-21).

**Required telemetry.** LS-06: Kubernetes API audit log; LS-10: MinIO audit log; LS-02: auditd on vm-web; LS-01: sudo log on vm-web; LS-12: Wazuh agent status (manager)

**Actor.** WSL Ubuntu: admin client certificate (stolen kubeconfig), logging-probe token, shop-api key; SSH as ops on vm-web.

**Safe simulation.** a DISPOSABLE ConfigMap shaped like a Fluent Bit configuration is created in monitoring (explicit flag), its output section removed, then deleted (the real Fluent Bit and Falco are never touched); the probe tries to delete Falco (dry run, refused); the workload key tries to switch the MinIO audit webhook off (refused); an audit-rules file is created and removed; the Wazuh agent on vm-web is stopped for 5 seconds.

| Test | Kind | What happens | Expected rule | Rule description |
|---|---|---|---|---|
| S6-B1 | benign | Administrator checks the agent status | 5402/5403 (benign: visibility only, no detection alert) |  |
| S6-B2 | benign | Application Deployment annotated (not logging) | 100116 (benign: visibility only, no detection alert) | K8s cluster-admin change: $(verb) $(objectRef.resource) $(objectRef.namespace)/$(objectRef.name) |
| S6-P1 | positive | Disposable log-pipeline ConfigMap altered (output removed) | 101162 | DET-16 Cloud audit logging modified: $(verb) $(objectRef.resource) monitoring/$(objectRef.name) by $(user.user |
| S6-P2 | positive | Disposable log-pipeline ConfigMap deleted | 101162 | DET-16 Cloud audit logging modified: $(verb) $(objectRef.resource) monitoring/$(objectRef.name) by $(user.user |
| S6-P3 | positive | ServiceAccount tries to delete the Falco DaemonSet (dry run, 403) | 101163 | DET-16 Attempt to modify cloud audit logging denied: $(verb) $(objectRef.resource) monitoring/$(objectRef.name |
| S6-P4 | positive | Workload key tries to switch the MinIO audit webhook off (403) | 101166 | DET-16 Attempt to modify MinIO configuration denied: $(api.name) by key $(accessKey) -> $(api.statusCode) |
| S6-P5 | positive | auditd: audit-rules directory written | 101212 | DET-21 Monitoring agent disabled: audit configuration changed by auid $(audit.auid) ($(audit.exe)) on $(hostna |
| S6-P6 | positive | sudo: command aimed at the Wazuh agent service | 101214 | DET-21 Monitoring agent disabled: $(srcuser) ran a command that stops or blinds monitoring on $(hostname): $(c |
| S6-P7 | positive | Wazuh agent stopped on vm-web (5 s) | 101210 | DET-21 Monitoring agent disabled: Wazuh agent stopped on $(agent.name) ($(extra_data)) |

**Expected false positives.** Planned maintenance: Helm upgrades of the logging stack (excluded by the Terraform field manager, rule 101168), agent restarts during patching, audit rule updates by configuration management.

**Cleanup.** Disposable ConfigMap deleted (verify 404) Audit-rules file removed (verify absent) Wazuh agent restarted (verify active on vm-web and connected in the manager)

## Execution order

S1 (benign failures, 130 s pause so they leave DET-01's 120 s window, then the burst), S2, S3, S4, S5, S6 last: the agent stop loses events the agent has not shipped yet, so every vm-web event of S6 is written 30 s before it.
