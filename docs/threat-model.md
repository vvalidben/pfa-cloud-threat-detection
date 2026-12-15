# Threat Model

> **Sprint 1 deliverable** (OBJ-01, PH3-03). Version 1.0, 2026-12-15. Status: **for review**.
> Architecture referenced: [architecture.md](architecture.md) (zones Z0-Z5, trust boundaries TB1-TB7, components C-xx, weaknesses V-xx). Controls referenced: [security-controls.md](security-controls.md) (SC-xx). Detections and log sources: [log-source-matrix.csv](log-source-matrix.csv) (DET-xx, LS-xx).

---

## 1. Scope and method

The model has two parts, because the system has two very different roles:

| Part | Question | Method |
|---|---|---|
| **A: Threats the platform must detect** (§4-§6) | What would an attacker do to a cloud environment like the lab, and can we see it? | Scenario-based modelling of the 7 required threat categories, attack paths in **MITRE ATT&CK** (Enterprise: Cloud + Containers + Linux), each step mapped to detections and log sources |
| **B: Threats to the platform itself** (§7) | Can an attacker blind, fool or abuse the monitoring and response platform? | **STRIDE** per trust boundary and component |

**Rating.** Likelihood and impact are rated 1-5 for a **real-world** cloud environment (informed by CSA Top Threats 2024 and public incidents), not for our lab, where every attack is deliberately possible. Risk = L × I. The lab exists to show that each high-risk scenario is **detected and contained**.

**Assumptions.**
- The Windows host and the management zone Z0 are trusted (AL-07).
- The hypervisor boundary holds.
- Lab credentials are only valid inside the lab.
- The attacker starts with network access to the lab segment (vm-attacker), modelling an external attacker reaching exposed services.

## 2. Assets and security objectives

| Asset | Where | C | I | A | Why it matters |
|---|---|---|---|---|---|
| A1 Customer data (orders, invoices) | PostgreSQL, `shop-invoices` bucket | **High** | High | Med | Primary exfiltration target |
| A2 Backups | `backups` bucket | High | **High** | Med | Ransom / destruction target |
| A3 Cloud identities and keys (MinIO keys, K8s SA tokens, kubeconfigs, AWS keys) | MinIO, K8s, vm-bastion, `.env` | **High** | High | — | Keys to everything (CSA #2: IAM) |
| A4 Compute capacity | vm-k3s, (AWS) | — | Med | **High** | Cryptojacking target |
| A5 Configuration (bucket policies, RBAC, audit config) | MinIO, K8s, (AWS) | — | **High** | Med | Misconfiguration = CSA #1 threat |
| A6 Security telemetry (logs, alerts) | Agents, Fluent Bit, Falco, indexer | Med | **High** | **High** | Evidence; target of defense evasion |
| A7 Response capability (n8n credentials, TheHive) | Z3 | High | High | High | Can modify the lab; must not be abused |

## 3. Threat actors

| Actor | Motivation | Typical entry | Relevant scenarios |
|---|---|---|---|
| TA1 Opportunistic external attacker / botnet | Cryptomining, resale of access | Brute force, exposed services, leaked keys | TM-02, TM-05 |
| TA2 Credential thief (infostealer operator, access broker) | Data theft, extortion | Stolen keys/tokens used from new IPs | TM-01, TM-02, TM-04, TM-06 |
| TA3 Targeted intruder | Data exfiltration, persistence | Chained misconfigurations, privilege escalation, log tampering | All, esp. TM-01, TM-06, TM-07 |
| TA4 Careless or malicious insider (developer/CI) | Convenience or harm | Over-privileged identities, public buckets | TM-01, TM-03 |

---

## 4. Threat summary (part A)

| ID | Threat category (Sprint 1 brief) | Real-world L | I | Risk | Key techniques | Detections | Playbook |
|---|---|---|---|---|---|---|---|
| TM-01 | **IAM compromise** (privilege escalation and persistence through identities) | 4 | 5 | **20** | T1078.004, T1098.001/.003/.004/.006, T1136.001/.003 | DET-02, 03, 04, 07, 15, A2, A3 | PB-01, PB-02 |
| TM-02 | **Credential theft** | 5 | 5 | **25** | T1110.001, T1552.001, T1552.007, T1555.006, T1078 | DET-01, 02, 04, 08, 14, 20, A6 | PB-01, PB-02 |
| TM-03 | **Public storage exposure** | 4 | 5 | **20** | T1530 | DET-12, A4 + CSPM finding | PB-01 |
| TM-04 | **Suspicious API activity** | 4 | 3 | **12** | T1613, T1069, T1087.004, T1580, T1609, T1046, T1078.004 | DET-05, 14, 17, 18, 19, A5 | PB-01 |
| TM-05 | **Resource hijacking** | 4 | 3 | **12** | T1610, T1611, T1059.004, T1496.001 | DET-06, 09, 10, 11 | PB-03 |
| TM-06 | **Data exfiltration** | 4 | 5 | **20** | T1530, T1537, T1078.004 | DET-12, 13, 14, 20, A4 | PB-01 |
| TM-07 | **Logging manipulation** | 3 | 5 | **15** | T1562.001, T1562.008, T1070.002 | DET-16, 21, A1 | PB-04 (optional) |

---

## 5. Threat scenarios

<!-- diagram: 07-attack-chain -->
```mermaid
flowchart LR
  subgraph LOCAL["Reference attack chain · local lab"]
    direction LR
    A1["1 · Recon<br/>scan lab<br/>T1046<br/>DET-17"]
    A2["2 · Initial access<br/>SSH brute force devops@vm-bastion<br/>T1110.001 · T1078<br/>DET-01 · DET-02"]
    A3["3 · Persistence<br/>add SSH key · sudo abuse<br/>T1098.004 · T1136.001<br/>DET-03 · DET-04"]
    A4["4 · Credential access<br/>kubeconfig in home dir<br/>T1552.001<br/>DET-04 FIM"]
    A5["5 · Discovery<br/>K8s API enumeration<br/>T1613 · T1069<br/>DET-19"]
    A6["6 · Credential access<br/>read secrets · ConfigMap with MinIO key<br/>T1552.007<br/>DET-08"]
    A7["7 · Privilege escalation<br/>cluster-admin binding · privileged pod<br/>T1098.006 · T1610 · T1611<br/>DET-07 · DET-06 · DET-11"]
    A8["8 · Defense evasion<br/>delete Falco · Fluent Bit · stop agent<br/>T1562.001<br/>DET-16 · DET-21"]
    A9["9 · Impact<br/>cryptominer pod<br/>T1496.001 · T1059.004<br/>DET-10 · DET-09"]
    A10["10 · Collection and exfiltration<br/>bucket public · mass download · new key<br/>T1530 · T1078.004 · T1098.001<br/>DET-12 · DET-13 · DET-14 · DET-15"]
    A1 --> A2 --> A3 --> A4 --> A5 --> A6 --> A7 --> A8 --> A9
    A6 --> A10
  end

  subgraph AWSC["Parallel chain · optional AWS track"]
    direction LR
    B1["Stolen access key<br/>T1078.004"]
    B2["Enumeration burst<br/>T1087.004 · T1580<br/>DET-A5"]
    B3["Create user or key<br/>T1136.003 · T1098.001<br/>DET-A2"]
    B4["Attach admin policy<br/>T1098.003<br/>DET-A3"]
    B5["Stop CloudTrail<br/>T1562.008<br/>DET-A1"]
    B6["Public bucket policy<br/>T1530<br/>DET-A4"]
    B7["Bulk SSM SecureString read<br/>T1555.006<br/>DET-A6"]
    B1 --> B2 --> B3 --> B4 --> B5 --> B6
    B4 --> B7
  end
```
<!-- /diagram -->

The reference chain is the backbone of the Sprint 5 attack campaign. Each scenario below can also be run on its own.

### TM-01: IAM compromise
**Description.** An attacker who holds *some* identity escalates and persists through the identity layer: binding themselves to admin roles, creating new keys or accounts, or adding SSH keys. IAM weaknesses are CSA 2024's #2 threat.

| Step | Action in the lab | ATT&CK | Precondition | Detection | Log source |
|---|---|---|---|---|---|
| 1 | Log in to vm-bastion as `devops` with a guessed password | T1078 | V-01 | DET-02 | LS-01 |
| 2 | Add an SSH key to `~/.ssh/authorized_keys`; create a local user `backup2` in group sudo | T1098.004, T1136.001 | V-02 | DET-04, DET-03 | LS-03, LS-02, LS-01 |
| 3 | With the `ci-runner` token, create a ClusterRoleBinding to `cluster-admin` | T1098.006 | V-03 | DET-07 | LS-06 |
| 4 | With `dev-alice`'s key, create a new MinIO service account (persistent key) | T1098.001, T1136.003 | V-06 | DET-15 | LS-10 |
| 5 *(AWS)* | `CreateAccessKey` for another user, `AttachUserPolicy AdministratorAccess` | T1098.001, T1098.003 | `/lab/dev-bob` | DET-A2, DET-A3 | LS-14 |

**Preventive controls (production):** least privilege (SC-12, SC-15), no standing admin and short-lived credentials (SC-13), MFA (SC-14), permission boundaries (SC-16), key-only SSH (SC-10).
**Response:** PB-01 (disable new key), PB-02 (lock account, block IP).
**Residual / gaps:** A role binding to a *non-admin but dangerous* role (e.g. `pods/exec` everywhere) needs a curated list of risky verbs; DET-07 v1 covers `cluster-admin` and wildcard roles only.

### TM-02: Credential theft
**Description.** Credentials are obtained by guessing, by finding them in files or configs, or through APIs that expose secrets, then used as valid accounts. This is how the most damaging public cloud breaches started.

| Step | Action | ATT&CK | Precondition | Detection | Log source |
|---|---|---|---|---|---|
| 1 | Hydra brute force on vm-bastion SSH | T1110.001 | V-01 | DET-01 (+ DET-18 on TI match) | LS-01 |
| 2 | Brute force PostgreSQL `readonly` | T1110.001 | V-07 | DET-20 | LS-11 |
| 3 | Read the kubeconfig left in `/home/devops` | T1552.001 | V-03 | DET-04 (FIM/audit watch on the file) | LS-03, LS-02 |
| 4 | List and get Secrets and ConfigMaps cluster-wide with the `ci-runner` token, and extract `dev-alice`'s key from `shop-legacy-config` in ns `shop` (cross-namespace read) | T1552.007 | V-03, V-05 | DET-08 | LS-06 |
| 5 | Use the stolen key from vm-attacker (a new source IP) | T1078.004 | V-05 | DET-14 | LS-10 |
| 6 *(AWS)* | Bulk `GetParameters --with-decryption` | T1555.006 | SSM params | DET-A6 | LS-14 |

**Preventive:** no secrets in ConfigMaps or Git (SC-20, SC-21), secret access only through scoped RBAC (SC-15), network restriction of management APIs (SC-34), MFA (SC-14), rate limiting/lockout (not in lab, by design).
**Response:** PB-01 (disable key), PB-02 (block IP, lock account).
**Residual / gaps:** Reading a ConfigMap that *contains* a secret is indistinguishable from normal reads without content inspection. DET-08 therefore focuses on *who* reads cross-namespace. CSPM (LS-13) flags plaintext secrets in ConfigMaps as prevention.

### TM-03: Public storage exposure
**Description.** A bucket holding sensitive data becomes publicly readable through a policy or ACL change, by mistake (insider) or on purpose (attacker staging exfiltration). This is the classic cloud misconfiguration (CSA 2024 #1).

| Step | Action | ATT&CK | Precondition | Detection | Log source |
|---|---|---|---|---|---|
| 1 | `mc anonymous set download` on `shop-invoices` with `dev-alice`'s key | T1530 (staging) | V-06 | DET-12 | LS-10 |
| 2 | Anonymous `GetObject` from vm-attacker | T1530 | step 1 | DET-13 (anonymous principal) | LS-10 |
| 3 *(AWS)* | `PutBucketPolicy` with `Principal: *` or another account / `DeletePublicAccessBlock` | T1530, T1537 | `/lab/dev-bob` | DET-A4 | LS-14 |
| — | Posture: bucket is public | — | — | CSPM finding | LS-13 |

**Baseline:** `shop-public-assets` is public by design and allow-listed in DET-12 to avoid false positives.
**Preventive:** block-public-access by default, policy guardrails (SC-16), least privilege on `PutBucketPolicy` (SC-12).
**Response:** PB-01 reverts the policy (private) and disables the key that changed it.
**Residual:** exposure window = MTTD + response time; measured in S5.

### TM-04: Suspicious API activity
**Description.** Control-plane API use that is abnormal in volume, source, identity or verb: enumeration bursts, interactive exec into workloads, use from new locations, scans and TI-listed sources.

| Step | Action | ATT&CK | Detection | Log source |
|---|---|---|---|---|
| 1 | Nmap scan of the lab | T1046 | DET-17 | LS-05 |
| 2 | Enumeration with a low-privilege token: many 403s (`kubectl auth can-i --list`, list across namespaces) | T1613, T1069 | DET-19 | LS-06 |
| 3 | MinIO enumeration of buckets/policies with a key lacking rights (AccessDenied burst) | T1580 (analogue), T1087 | DET-19 | LS-10 |
| 4 | `kubectl exec -it` into the `shop-api` pod | T1609 | DET-05 | LS-06 |
| 5 | Key used from an unexpected source IP | T1078.004 | DET-14 | LS-10 |
| 6 | Connection from a TI-listed IP (injected test events, AL-02) | T1071 | DET-18 | LS-01/04/05, LS-16 |
| 7 *(AWS)* | `AccessDenied` burst on List/Get/Describe | T1087.004, T1580 | DET-A5 | LS-14 |

**Preventive:** network restriction of the K8s API (SC-34), least privilege (SC-15).
**Response:** PB-01 when tied to a key; otherwise analyst triage in TheHive.
**Residual:** "API request spike" baselining is basic (fixed thresholds). Adaptive baselines are AL-09 and could be explored in the optional ML notebook.

### TM-05: Resource hijacking
**Description.** Attacker workloads consume compute for cryptomining, typically through a privileged or escaped container (TeamTNT-style campaigns against exposed clusters).

| Step | Action | ATT&CK | Precondition | Detection | Log source |
|---|---|---|---|---|---|
| 1 | Create a privileged pod with a hostPath `/` mount in ns `ci` | T1610 | V-03, V-04 | DET-06 | LS-06 |
| 2 | Shell inside the container | T1059.004 | — | DET-09 | LS-07 |
| 3 | `nsenter -t 1 -m -u -i -n` / chroot to the host | T1611 | step 1 | DET-11 | LS-07 |
| 4 | Start the miner simulator (`xmrig`-named process, CPU load, DNS lookup of a pool domain; no egress in run mode) | T1496.001 | — | DET-10 | LS-07, LS-08, LS-05 |

**Preventive:** Pod Security Admission `restricted`/`baseline` (SC-43), RBAC on pod creation (SC-15), egress deny (SC-33, SC-34), resource quotas.
**Response:** PB-03 (quarantine NetworkPolicy + scale to 0, evidence captured first).
**Residual:** a miner renamed and using DoH or an IP pool would evade name/DNS signals; CPU-based detection is optional (metrics not in scope).

### TM-06: Data exfiltration
**Description.** Bulk extraction of sensitive data from storage or the database to attacker infrastructure.

| Step | Action | ATT&CK | Detection | Log source |
|---|---|---|---|---|
| 1 | `mc mirror shop-invoices` with the stolen key, from vm-attacker | T1530 | DET-13, DET-14 | LS-10 |
| 2 | Make the bucket public, then download anonymously | T1530 | DET-12, DET-13 | LS-10 |
| 3 | Log in to PostgreSQL as `readonly` from vm-attacker and dump tables | T1078, T1005 (analogue) | DET-20 (login); bulk-read detection is a gap | LS-11 |
| 4 *(AWS)* | Bucket policy granting another account (Stratus `s3-backdoor-bucket-policy`) | T1537 | DET-A4 | LS-14 |

**Preventive:** egress control (SC-33: no route out in run mode), least privilege (SC-12), private-by-default buckets.
**Response:** PB-01 (disable key, re-private bucket).
**Residual / gaps:** DB bulk-read detection needs statement-level logging (`pgaudit`). It is listed as a candidate improvement, not required.

### TM-07: Logging manipulation
**Description.** The attacker blinds detection by disabling or altering telemetry, which is CSA's "limited visibility" concern and ATT&CK *Impair Defenses*.

| Step | Action | ATT&CK | Detection | Log source |
|---|---|---|---|---|
| 1 | With cluster-admin, delete the Falco and Fluent Bit DaemonSets | T1562.001 | DET-16 (delete captured in the K8s audit log, which the **host agent** reads, not Fluent Bit) | LS-06 |
| 2 | MinIO audit webhook disabled (`mc admin config set … audit_webhook enable=off`) | T1562.008 (analogue) | DET-16 (config change audited) + DET-21 (silence) | LS-10, LS-17 |
| 3 | On vm-bastion: `systemctl stop wazuh-agent`, clear `auth.log` / shell history | T1562.001, T1070.002, T1070.003 | DET-16 (agent disconnected, LS-12); FIM/auditd for log deletion | LS-12, LS-02, LS-03 |
| 4 *(AWS)* | `StopLogging` / `DeleteTrail` | T1562.008 | DET-A1 | LS-14 |

**Design response.** The K8s audit log is collected **outside** Kubernetes by the host agent (SC-51). Source silence is detected independently (SC-52, DET-21). Events already shipped cannot be recalled (SC-50).
**Residual:** an attacker with **root on vm-k3s** can stop both the API-server audit and the agent. The last events before that (escape, agent stop) are already in the SIEM, and the agent-disconnected alert fires. Nothing can be collected *after* that point (AL-05).

---

## 6. MITRE ATT&CK mapping

Status column: **P** = planned for the local track (mandatory scope); **O** = optional AWS track; **G** = known gap (documented, not covered).

| Tactic | Technique | ID | Threat | Detection | Track |
|---|---|---|---|---|---|
| Reconnaissance / Discovery | Network Service Discovery | T1046 | TM-04 | DET-17 | P |
| Discovery | Container and Resource Discovery | T1613 | TM-04 | DET-19 | P |
| Discovery | Permission Groups Discovery | T1069 | TM-04 | DET-19 | P |
| Discovery | Account Discovery: Cloud Account | T1087.004 | TM-04 | DET-A5 (DET-19 analogue) | O |
| Discovery | Cloud Infrastructure Discovery | T1580 | TM-04 | DET-A5 | O |
| Initial Access / Persistence / PrivEsc / Defense Evasion | Valid Accounts | T1078 | TM-01, TM-02 | DET-02, DET-20 | P |
| same | Valid Accounts: Cloud Accounts | T1078.004 | TM-02, TM-04, TM-06 | DET-14 | P (+O) |
| Credential Access | Brute Force: Password Guessing | T1110.001 | TM-02 | DET-01, DET-20 | P |
| Credential Access | Unsecured Credentials: Credentials In Files | T1552.001 | TM-02 | DET-04 | P |
| Credential Access | Unsecured Credentials: Container API | T1552.007 | TM-02 | DET-08 | P |
| Credential Access | Credentials from Password Stores: Cloud Secrets Management Stores | T1555.006 | TM-02 | DET-A6 | O |
| Persistence | Create Account: Local Account | T1136.001 | TM-01 | DET-03 | P |
| Persistence | Create Account: Cloud Account | T1136.003 | TM-01 | DET-15 (analogue), DET-A2 | P/O |
| Persistence / PrivEsc | Account Manipulation | T1098 | TM-01 | DET-03 | P |
| Persistence / PrivEsc | Account Manipulation: Additional Cloud Credentials | T1098.001 | TM-01 | DET-15, DET-A2 | P/O |
| Persistence / PrivEsc | Account Manipulation: Additional Cloud Roles | T1098.003 | TM-01 | DET-A3 | O |
| Persistence / PrivEsc | Account Manipulation: SSH Authorized Keys | T1098.004 | TM-01 | DET-04 | P |
| Persistence / PrivEsc | Account Manipulation: Additional Container Cluster Roles | T1098.006 | TM-01 | DET-07 | P |
| Execution | Container Administration Command | T1609 | TM-04, TM-05 | DET-05, DET-09 | P |
| Execution | Command and Scripting Interpreter: Unix Shell | T1059.004 | TM-05 | DET-09 | P |
| Defense Evasion / Execution | Deploy Container | T1610 | TM-05 | DET-06 | P |
| Privilege Escalation | Escape to Host | T1611 | TM-05 | DET-06, DET-11 | P |
| Impact | Resource Hijacking: Compute Hijacking | T1496.001 | TM-05 | DET-10 | P |
| Collection | Data from Cloud Storage | T1530 | TM-03, TM-06 | DET-12, DET-13, DET-A4 | P (+O) |
| Exfiltration | Transfer Data to Cloud Account | T1537 | TM-06 | DET-A4 | O |
| Collection | Data from Local System (DB dump analogue) | T1005 | TM-06 | — | G |
| Defense Evasion | Impair Defenses: Disable or Modify Tools | T1562.001 | TM-07 | DET-16, DET-21 | P |
| Defense Evasion | Impair Defenses: Disable or Modify Cloud Logs | T1562.008 | TM-07 | DET-16 (analogue), DET-A1 | P/O |
| Defense Evasion | Indicator Removal: Clear Linux or Mac System Logs | T1070.002 | TM-07 | partial (FIM/auditd), no dedicated DET | G |
| Defense Evasion | Indicator Removal: Clear Command History | T1070.003 | TM-07 | — | G |
| Command and Control | Application Layer Protocol (TI-matched peer) | T1071 | TM-04 | DET-18 | P |
| Persistence | Implant Internal Image | T1525 | — | — | G (out of scope) |

**Coverage of the six PFA Phase 3 techniques (local track alone):**

| PFA technique | Covered by |
|---|---|
| Valid Accounts | DET-02, DET-14, DET-20 |
| Create Cloud Account | DET-15 (+ DET-A2) |
| Unsecured Credentials | DET-04, DET-08 (+ DET-A6) |
| Data from Cloud Storage | DET-12, DET-13 (+ DET-A4) |
| Resource Hijacking | DET-10 |
| Impair Defenses | DET-16, DET-21 (+ DET-A1) |

Technique IDs are from ATT&CK Enterprise (Cloud, Containers and Linux platforms). They are re-validated against the current ATT&CK release when the Navigator layer is generated from `log-source-matrix.csv` in S4 (PH3-07). Sub-techniques added in recent releases (e.g. T1496.001, T1555.006) are the ones most likely to need checking.

---

## 7. Threats to the platform itself (part B, STRIDE)

| ID | STRIDE | Threat | Boundary / component | Controls | Residual |
|---|---|---|---|---|---|
| TP-01 | Spoofing | Rogue host enrolls as an agent and injects fake events | TB3 / C-30 | Enrollment password, per-agent keys, firewall source scoping (SC-50, SC-32) | A compromised *enrolled* host can forge events about itself |
| TP-02 | Spoofing | Forged webhook to n8n triggers containment ("make the SOC attack itself") | TB4 / C-40 | n8n unreachable from Z1/Z4 (SC-30, SC-31); shared secret; **alert re-verified in the indexer before any action** (SC-65) | Low |
| TP-03 | Tampering | Attacker disables in-cluster sensors (Falco, Fluent Bit) | Z1 / C-17, C-18 | Host-side audit collection (SC-51), silence detection (SC-52), FIM on configs (SC-53) | Blind after node root (AL-05) |
| TP-04 | Tampering | Logs altered or deleted on a target before shipping | Z1 / agents | Near-real-time shipping; auditd/FIM on log files (SC-50, SC-53) | Seconds-wide window |
| TP-05 | Tampering | Detection rules or SIEM config changed without review | Z2 / Git | Rules as code, PR review, CI (SC-60, SC-80) | Local admin can bypass (trusted Z0) |
| TP-06 | Repudiation | Containment actions with no record of who or why | Z3 | TheHive case log + n8n execution log + Wazuh API audit (SC-63) | — |
| TP-07 | Information disclosure | Secrets committed to Git or written to logs | repo, LS-06 | gitleaks pre-commit + CI (SC-20); audit policy `Metadata` for secrets (SC-22) | Human error, mitigated by rotation |
| TP-08 | Information disclosure | SIEM/SOAR UIs reachable from Wi-Fi/LAN | Z2, Z3 | Bind to 127.0.0.1 (SC-31); firewall (SC-32) | Two-machine variant needs extra care (§4.6 of the architecture) |
| TP-09 | Information disclosure | Lab data leaked to TI providers | TB6 | Only public IPs/domains sent (SC-61) | — |
| TP-10 | Denial of service | Log or alert flood fills disk or hits Telegram rate limits | Z2, Z3 | ISM retention + disk alert (SC-54); frequency suppression; batching and rate limits (SC-62) | Short degradation |
| TP-11 | Denial of service | Attacker triggers active response against the host or platform IPs (self-DoS) | TB3 | AR whitelist of 10.10.10.1 and the platform (SC-64); containment allow-list (SC-62) | — |
| TP-12 | Elevation of privilege | Abuse of SOAR credentials to take over the lab or cloud | Z3 / TB5 | Scoped identities, no cluster-admin or MinIO root in n8n, short-lived tokens (SC-12, SC-13) | Lab-scoped impact |
| TP-13 | Elevation of privilege | VM escape from Z1 to the Windows host | Hyper-V | Hypervisor boundary (SC-30); no host tooling | Accepted (AL-07) |
| TP-14 | Tampering / EoP | Compromised or unmaintained images (MinIO maintenance mode) | supply chain | Pinned digests, image provenance, platform images from official sources (SC-41) | Known CVEs in the deliberately old target |
| TP-16 | Elevation of privilege | Abuse of the Hyper-V automation channel (WinRM) to control VMs or the host | Host / Z0 | Listener on 127.0.0.1 only, inbound WinRM rules disabled, dedicated non-admin identity in *Hyper-V Administrators*, Basic auth and unencrypted traffic off, password only in `.env` (SC-17) | A local attacker already on the host (out of scope, AL-07) |
| TP-15 | Elevation of privilege / financial | Leaked AWS credentials used to run paid services | Z5 / AWS | Permission boundary denying compute (SC-16), budget alarm (SC-03), short-lived sessions (SC-13), destroy after session | Small, bounded |

## 8. Out of scope and accepted threats
- Phishing and other social engineering against the students; physical theft of the laptop.
- Attacks against Docker Desktop, Hyper-V or Windows themselves (AL-07).
- Advanced evasion (kernel rootkits, eBPF tampering, encrypted C2) beyond what Falco and Suricata see by default.
- Real-world egress exfiltration channels (DNS tunnelling, HTTPS to cloud storage): the lab has no egress in run mode, by design.
- Supply-chain attacks on application code (CNAS-4); only image provenance is covered.

## 9. Review triggers
Update this model when: a new asset or log source is added; a detection is dropped; the AWS track is activated; the two-machine variant is adopted; or a Sprint 5 test reveals an unmodelled path.
