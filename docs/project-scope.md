# Project Scope: Cloud Threat Monitoring and Detection Platform

> **PFA**: *Conception d'une plateforme de supervision et de détection des menaces dans le Cloud*
> CIR, supervised by Pr. JAADOUNI Hatim, academic year 2026-2027
> **Status**: PROPOSED, awaiting student approval, then supervisor validation (Gate G0)
> **Version**: 0.1 (Sprint 0), 2026-12-15
> **Related**: [requirements-traceability.csv](requirements-traceability.csv), [technology-decision-matrix.md](technology-decision-matrix.md), [decision-log.md](decision-log.md), [risk-register.md](risk-register.md), [roadmap.md](roadmap.md)

---

## 1. Problem statement

The PFA brief asks:

> *Comment concevoir et déployer une plateforme capable de superviser une infrastructure Cloud, de détecter les menaces en quasi temps réel et de faciliter la réponse aux incidents ?*

The project builds a working, reproducible blue-team platform that:

1. collects telemetry from a deliberately vulnerable cloud-like lab,
2. detects the attacks most common in cloud environments (abuse of IAM and credentials, exposed storage, container abuse, resource hijacking, defence evasion),
3. sends alerts into a response workflow (notification, ticket, automatic containment), and
4. proves its effectiveness with measured attack simulations.

## 2. Objectives and success criteria

| ID | Objective (PFA §2) | Measurable success criterion |
|----|--------------------|------------------------------|
| OBJ-01 | Understand cloud risks and threat models | State of the art (5-10 pages) covers shared responsibility, IAM, network, storage, containers, CSA Top Threats, OWASP Cloud-Native Top 10, SIEM/XDR/CSPM/CWPP/SOAR and ATT&CK Cloud. Each lab asset has a threat model. |
| OBJ-02 | Design the monitoring architecture | Architecture dossier with a 5-layer view, network diagram and data-flow diagram. Each technology choice traces to a decision-log entry. |
| OBJ-03 | Deploy a controlled vulnerable lab | Lab rebuilt from a clean `git clone` with documented commands in **≤ 45 min**. `destroy` leaves no residue. |
| OBJ-04 | Implement detection | **≥ 15** documented rules mapped to ATT&CK (target 18), including **≥ 2** correlation rules. Dashboards: SOC overview, ATT&CK coverage, lab health. |
| OBJ-05 | Simulate attacks and measure detection | **≥ 6** scenarios (the 6 named in the PFA), target **≥ 80 %** detection rate on executed procedures, MTTD measured per scenario, false positives counted over a **≥ 24 h** benign baseline. |
| OBJ-06 | Automate response | **3** playbooks run end to end: attack → alert → enriched notification → ticket → automatic containment. |

## 3. Recommended solution in one paragraph

The recommended design is local-first and hybrid. The mandatory scope runs entirely on the student's laptop at **USD 0**. It consists of a "local private cloud" lab (Hyper-V VMs, a k3s Kubernetes cluster, an S3-compatible object store with its own IAM-style users and policies, and PostgreSQL), monitored by **Wazuh**, with **Falco** and **Suricata** as additional sensors. Alerts go to **n8n** (SOAR), **TheHive** (cases) and **Telegram**. An *optional* AWS extension monitors real AWS control-plane telemetry: IAM, CloudTrail and S3 only, with no compute. It is enabled only if the student is eligible for the AWS Free plan, which cannot incur charges. Without it, public real-world CloudTrail datasets are replayed. Full reasoning: [technology-decision-matrix.md](technology-decision-matrix.md).

## 4. Target architecture (5 layers, PFA §3)

> Superseded in detail by **[architecture.md](architecture.md)** (Sprint 1). The overview below is synced from `docs/diagrams/01-overall-architecture.mmd`.

<!-- diagram: 01-overall-architecture -->
```mermaid
flowchart TB
  subgraph L1["L1 · Cloud Infrastructure"]
    BAS["vm-bastion<br/>SSH jump host"]
    WEB["vm-web<br/>Nginx legacy site"]
    K3S["vm-k3s · k3s<br/>shop apps · ci-runner<br/>MinIO · PostgreSQL"]
    AWS[("Optional AWS account<br/>IAM · CloudTrail · S3<br/>no compute")]
  end

  subgraph L2["L2 · Log Collection"]
    AGT["Wazuh agents<br/>logs · FIM · auditd · SCA"]
    KAUD["K8s API audit log"]
    FAL["Falco runtime sensor"]
    FB["Fluent Bit<br/>MinIO audit · container logs"]
    SUR["Suricata network IDS"]
    WOD["Wazuh aws-s3 module<br/>optional"]
  end

  subgraph L3["L3 · SIEM and Processing"]
    MGR["Wazuh manager<br/>remoted · decoders · analysisd"]
    IDX[("Wazuh indexer<br/>OpenSearch · ISM retention")]
    DSH["Wazuh dashboard<br/>health · SOC · ATT&CK views"]
  end

  subgraph L4["L4 · Detection and Analysis"]
    RULES["Detection library<br/>DET-01..21 · DET-A1..A6<br/>Sigma → Wazuh XML"]
    COR["Correlation rules"]
    TI["Threat intelligence<br/>OTX CDB list · AbuseIPDB"]
    CSPM["CSPM<br/>Prowler · kube-bench"]
    NAV["ATT&CK Navigator<br/>coverage layer"]
  end

  subgraph L5["L5 · Incident Response"]
    N8N["n8n SOAR<br/>PB-01 · PB-02 · PB-03"]
    HIVE["TheHive cases"]
    TG["Telegram"]
    AR["Wazuh active response"]
    BACK["Containment back to L1:<br/>block IP · disable key<br/>quarantine pod · scale to 0"]
  end

  L1 -- "logs · audit · syscalls<br/>packets · CloudTrail" --> L2
  L2 -- "1514/tcp encrypted<br/>S3 pull" --> L3
  L3 -- "decoded events<br/>rules run in analysisd" --> L4
  L4 -- "alerts level ≥ 10<br/>integratord · active response" --> L5
  MGR --> IDX --> DSH
  N8N --> HIVE
  N8N --> TG
  N8N --> BACK
  AR --> BACK
```
<!-- /diagram -->

### Mapping of PFA cloud concepts to the local lab

| Cloud concept in the PFA | Local equivalent (mandatory track) | Real cloud (optional AWS track) |
|---|---|---|
| VPC / network | Hyper-V internal switch 10.10.10.0/24 + K8s NetworkPolicies | n/a (no VPC resources, to stay at $0) |
| VMs | 3 Ubuntu Server VMs on Hyper-V (bastion, web, k3s node) + on-demand attacker VM | n/a |
| Kubernetes | k3s single node in its own Hyper-V VM (DEC-013) | n/a |
| Object storage / bucket | S3-compatible object store (S3 API, bucket policies, anonymous access) | 1 small S3 bucket |
| IAM users / access keys | Object-store users + access keys + policies; K8s ServiceAccounts + RBAC; Linux accounts | IAM users, roles, policies |
| Database | PostgreSQL (StatefulSet in k3s) | n/a |
| Control-plane audit log (CloudTrail) | K8s API audit log + object-store audit log | CloudTrail (management events) |
| VPC Flow Logs | Suricata flow/EVE events | n/a |
| GuardDuty | Wazuh rules + Falco + Suricata | n/a (paid after trial) |

## 5. In scope

### 5.1 Mandatory (MUST): needed to meet the PFA deliverables

| # | Item | Trace |
|---|------|-------|
| M1 | Cahier des charges + state of the art (5-10 pages) | DEL-01, PH0-04 |
| M2 | Architecture dossier (5 layers, network, data flows, justified choices) | DEL-02, OBJ-02 |
| M3 | Reproducible lab as code: Terraform (Hyper-V VMs with cloud-init, K8s baseline, optional AWS) + Ansible, in Git | DEL-03, PH1-01, PH1-05 |
| M4 | Lab assets: 3 VMs (incl. the k3s node), k3s cluster, object store with IAM-style users, PostgreSQL, network segmentation | ARC-01, PH1-01 |
| M5 | Wazuh single-node (manager + indexer + dashboard), agents on all hosts | ARC-02a, ARC-03, PH2-01 |
| M6 | Control-plane audit logs ingested (K8s audit + object-store audit; CloudTrail on the AWS track) | ARC-02b |
| M7 | Application + DB logs with custom decoders | ARC-02c |
| M8 | ≥ 15 detection rules (Sigma source + Wazuh XML), ATT&CK-mapped, tested, documented | DEL-05, PH3-01, PH3-03, PH3-07 |
| M9 | ≥ 1 threat-intelligence enrichment (AbuseIPDB and/or OTX) | ARC-04c |
| M10 | Dashboards: inventory/health, SOC overview, ATT&CK coverage | ARC-05a, PH2-05 |
| M11 | 6 attack scenarios executed + test report (detection rate, MTTD, FPs) | DEL-06, PH4-01..04 |
| M12 | n8n + TheHive + Telegram; 3 automated playbooks with containment | DEL-07, ARC-05b-d, PH5-01..06 |
| M13 | Final report, slides, live demo, backup video | DEL-08, PH6-01..03 |
| M14 | DevSecOps hygiene: everything versioned, no secrets in Git (gitleaks), CI lint/validate | CON-02, CON-04 |
| M15 | Rules of engagement: attacks only against the student's own lab | PH4-05 |

### 5.2 Recommended (SHOULD): planned, can be cut if needed

- Falco (container runtime) and Suricata (network). Both are planned because the cryptominer, container-escape and scanning scenarios depend on them.
- Sigma-first detection-as-code with CI validation (PH3-02).
- Behavioural / threshold / sequence rules (ARC-04b) and ≥ 5 of the 7 anomaly ideas listed in PH3-04.
- CSPM scan: Prowler (Kubernetes provider, plus AWS if that track is on) or kube-bench (PH3-06).
- Index lifecycle policy that keeps disk use ≤ 30 GB (PH2-03).
- Playbooks structured on NIST SP 800-61 (PH5-02).

### 5.3 Optional enhancements (COULD): only after the mandatory scope is green

| # | Enhancement | Value | Condition |
|---|---|---|---|
| O1 | **AWS control-plane track** (IAM + CloudTrail + S3, Stratus Red Team AWS techniques, Prowler AWS) | High academic value: real CloudTrail | Free plan eligibility confirmed + approval (DEC-001) |
| O2 | Replay of public CloudTrail datasets (e.g. the flaws.cloud dataset) | Real cloud logs without an account | Default fallback if O1 is not possible |
| O3 | Isolation Forest anomaly-detection notebook on exported events | "Valorisée" by the PFA | Sprint 5 stretch |
| O4 | Prometheus + Grafana stack metrics | Nicer health dashboards | RAM headroom |
| O5 | Cortex analysers, MISP | Richer enrichment | RAM headroom (heavy) |
| O6 | Zeek, Caldera, Pacu, Metasploit | Extra coverage | Time |
| O7 | Azure for Students track (Activity Log via Wazuh Azure module) | Multi-cloud story | Academic e-mail + offer availability |

### 5.4 Out of scope (WON'T)

- GCP; managed compute or Kubernetes (EC2, EKS, AKS); GuardDuty; Secrets Manager. All excluded for cost.
- Elastic ML modules (paid subscription).
- Production-grade high availability, multi-node SIEM, long-term retention.
- Attacks on any system outside the student-owned lab. CloudGoat scenarios that create EC2 or other paid resources.
- Real cryptocurrency mining. The cryptominer scenario is simulated (miner-like process name, CPU stress, DNS lookups of known pool domains with traffic sinkholed).

## 6. Constraints

| ID | Constraint | Source |
|----|-----------|--------|
| C1 | **Budget: USD 0.** No paid service; free cloud credits must not be assumed. | Student (CON-07) |
| C2 | No provisioning or cloud sign-up before approval. | Student (CON-08) |
| C3 | **One laptop**: 16 GB RAM, i7-13650HX (14 cores / 20 threads), ~94 GB free on C:, Windows 11 Pro with WSL2, Docker and kubectl present. **Correction 2026-12-15:** the *hypervisor platform* is active (through WSL2), but the **Hyper-V role is not installed** (no `vmms` service): it must be enabled (admin + reboot) before the lab can be built (B6). Terraform, Ansible, Vagrant, AWS CLI and Azure CLI are not installed. | Host inspection 2026-12-15 (CON-09) |
| C4 | Attacks only inside the own lab. | PFA Phase 4 |
| C5 | No secrets in Git; budget alerts + `terraform destroy` after every cloud session. | PFA §10 |
| C6 | Weekly supervisor meeting. | PFA §10 |

### 6.1 RAM budget (the dominant technical constraint)

See [architecture.md §9](architecture.md#9-capacity-and-deployment-profiles): about 12.2 GB (`detect`), 14.2 GB (`respond`), and up to 15.9 GB for the full end-to-end demo. Mitigations: WSL2 memory cap, Hyper-V dynamic memory, Compose profiles, the two-machine variant (DEC-012) and the DFIR-IRIS fallback.

## 7. Assumptions (to confirm)

| ID | Assumption | Impact if false |
|----|-----------|-----------------|
| A1 | Project duration ≈ **16 weeks** (8 × 2-week sprints) from 2026-12-14; the defence date is not yet known. | Roadmap is compressed or stretched |
| A2 | ✅ Confirmed 2026-12-15: **binôme (2 people)**. Proposed role split in [roadmap.md](roadmap.md) §6. | Workload split |
| A3 | The student believes they have **never had an AWS account** (2026-12-15), so they are probably eligible for the AWS Free plan. Confirmed only at sign-up, which happens only after approval. | Optional track O1 falls back to O2 |
| A4 | The supervisor accepts a local private-cloud lab as "Cloud privé local", in the same spirit as the OpenStack/Proxmox option in the PFA. | Must be validated at G0 (risk R18) |
| A5 | ✅ Confirmed 2026-12-15: working documents in English; final report and cahier des charges in French. | Translation effort in S7 |
| A6 | A **second machine (a friend's)** may be available. Owner, specs (RAM/CPU/disk) and availability on demo day are still to be confirmed. | If confirmed, the SIEM moves there and RAM risk R01 drops (see R21) |

## 8. Known limitations (to state honestly in the report)

1. **Local emulation is not a hyperscaler.** K8s audit and object-store audit logs are structurally close to CloudTrail (who, what action, which resource, from where, result), but they are not CloudTrail. Rules written for them demonstrate the *method*. Optional track O1 or O2 provides real CloudTrail to show portability.
2. **Geo-based detections** (unusual country, impossible travel) need public source IPs. In a NAT'd local lab they can only be tested with injected or replayed events, which is declared as such.
3. **CloudTrail latency.** CloudTrail delivers to S3 in batches, typically within minutes, and Wazuh polls S3. Real cloud detections are therefore "near real time" in the minutes range, not seconds. This will be measured and reported.
4. **Single-node SIEM**, short retention, no HA. This is a lab-scale system, sized and documented as such.
5. **Laptop RAM** prevents running every optional tool (MISP, Cortex, Zeek, Prometheus) at once.
6. **ML** is an offline experiment (O3), not a production detection engine.

## 9. Ethics and rules of engagement (summary)

- Targets are limited to resources created by this project's IaC (an allow-list in every attack script).
- No scanning, brute force or exploitation of any external IP or domain. Lab network segments are internal-only. Outbound traffic from vulnerable workloads is blocked or sinkholed.
- Attack tooling runs inside Linux VMs or WSL, never on the Windows host. Windows Defender is not globally disabled.
- On the AWS track: only Stratus Red Team techniques that create no compute resources, run with short-lived credentials, followed by `cleanup` and `terraform destroy`.

The full document (`docs/rules-of-engagement.md`) will be written in Sprint 0 after approval.
