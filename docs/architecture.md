# Architecture: Cloud Security Monitoring and Threat Detection Platform

> **Sprint 1 deliverable** (DEL-02 *Dossier d'architecture*, OBJ-02). Version 1.0, 2026-12-15. Status: **for review**: design only, nothing deployed.
> **Companion documents:** [threat-model.md](threat-model.md) · [security-controls.md](security-controls.md) · [log-source-matrix.csv](log-source-matrix.csv) · [diagrams/](diagrams/) · [decision-log.md](decision-log.md)
> Diagrams are embedded from `docs/diagrams/*.mmd` (single source of truth, synced by `scripts/sync_diagrams.py`, render-tested).

---

## 1. Design principles and one design change

| # | Principle | How it shows up |
|---|---|---|
| P1 | **$0 by construction.** The mandatory scope never depends on a paid service or on credits. | Local lab on Hyper-V; AWS track optional and compute-free |
| P2 | **Hypervisor boundary between "untrusted" and "trusted".** | Every deliberately vulnerable asset runs in **Hyper-V VMs**. The monitoring and response platform runs in **Docker Desktop**. They never share a kernel. |
| P3 | **One-way telemetry.** Targets push events to the SIEM; they cannot reach anything else on the platform. | Only 1514/1515 tcp published towards the lab, firewall-scoped to agent IPs |
| P4 | **Least privilege for every non-human identity.** | Scoped RBAC for SOAR, Wazuh API, Fluent Bit; break-glass admins stored offline |
| P5 | **Everything as code, nothing manual.** | Terraform: Hyper-V network + VMs with cloud-init (DEC-014), K8s baseline, MinIO identities, optional AWS; Ansible for VM configuration, Docker Compose (platform), Git |
| P6 | **Weaknesses are deliberate, listed and contained.** | Register of vulnerabilities V-01..V-08 (§3.3); egress denied in run mode |
| P7 | **Observable by design.** Every attack step in the threat model has at least one log source. | [log-source-matrix.csv](log-source-matrix.csv) |

### Design change found during Sprint 1: DEC-013 (accepted 2026-12-15)

Sprint 0 planned the Kubernetes cluster as **k3d** (k3s inside Docker containers), next to the SIEM in Docker Desktop. Detailed design showed three problems:

1. **No real isolation.** k3d nodes are privileged containers. A container escape, which is one of the PFA's own scenarios, would land in the Docker Desktop VM that also runs Wazuh and n8n. The attacker could then tamper with the SIEM that is supposed to detect them.
2. **Wrong source IPs.** Traffic from Docker Desktop containers to Hyper-V VMs is NAT'd behind the host (10.10.10.1). Brute-force and scan alerts would show the host as the attacker, and Wazuh active response would block the host, cutting off its own agents.
3. **Falco kernel risk.** The WSL2 kernel driver question (spike SP-1) disappears on a standard Ubuntu kernel.

**New design:**
- k3s runs as a single node in its own Hyper-V VM (`vm-k3s`), with MinIO and PostgreSQL as workloads inside it.
- The attacker gets a small on-demand Hyper-V VM with its own IP (`vm-attacker`).
- Docker Desktop hosts **only** the trusted platform (Wazuh, n8n, TheHive).

RAM use is about the same (§9). DEC-003 is superseded and DEC-005 is amended (see decision log).

---

## 2. Five-layer architecture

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

| Layer | Responsibility | Components | Outputs | Requirements |
|---|---|---|---|---|
| **L1 Cloud Infrastructure** | The supervised "local private cloud": compute, orchestration, object storage, database, identities, network; optional real AWS control plane | vm-bastion, vm-web, vm-k3s (k3s, MinIO, PostgreSQL, apps), Hyper-V switch; AWS IAM/CloudTrail/S3 (optional) | Raw logs, audit events, syscalls, packets | ARC-01, PH1-01, OBJ-03 |
| **L2 Log Collection** | Capture, normalise to JSON lines, and ship every source securely | Wazuh agents (3), kube-apiserver audit, Falco, Fluent Bit, Suricata, aws-s3 wodle | Encrypted events to the manager | ARC-02a/b/c, PH2-01 |
| **L3 SIEM and Processing** | Receive, decode, run the analysis engine, index, retain, visualise | Wazuh manager, indexer (OpenSearch), dashboard, Filebeat | Indexed alerts, dashboards | ARC-03, ARC-05a, PH2-03/05 |
| **L4 Detection and Analysis** | Detection *content* and enrichment: rules, correlation, TI, posture, ATT&CK coverage. Rules execute inside the L3 analysis engine. | Detection library (Sigma + Wazuh XML), CDB lists, AbuseIPDB integration, Prowler/kube-bench, Navigator layer | Alerts with level + ATT&CK tags | ARC-04a/b/c, DEL-05, PH3-* |
| **L5 Incident Response** | Turn alerts into cases, notifications and containment | Wazuh active response, n8n, TheHive, Telegram | Cases, notifications, containment actions on L1 | ARC-05b/c/d, DEL-07, PH5-* |

---

## 3. Cloud infrastructure layer (L1)

<!-- diagram: 02-cloud-infrastructure -->
```mermaid
flowchart LR
  subgraph HV["Hyper-V internal switch pfa-lab · 10.10.10.0/24"]
    subgraph BAS["vm-bastion · 10.10.10.10 · Ubuntu 24.04 · 0.75 GB"]
      BAS1["sshd · password auth ON (V-01)"]
      BAS2["users: ops (key) · devops (weak password, NOPASSWD sudo: V-01, V-02)"]
      BAS3["kubeconfig for ns ci left in /home/devops (V-03)"]
    end
    subgraph WEB["vm-web · 10.10.10.20 · Ubuntu 24.04 · 1 GB"]
      WEB1["Nginx legacy site"]
      WEB2["Suricata IDS · AF_PACKET"]
    end
    subgraph K3S["vm-k3s · 10.10.10.30 · Ubuntu 24.04 · k3s single node · 2.5 GB"]
      subgraph NSSHOP["ns shop · PSA baseline"]
        FE["shop-frontend"]
        API["shop-api<br/>SA shop-api · no token automount"]
        CFG["ConfigMap shop-legacy-config<br/>contains dev-alice MinIO key (V-05)"]
      end
      subgraph NSCI["ns ci · PSA privileged (V-04)"]
        CIR["ci-runner<br/>SA ci-runner · over-privileged (V-03)"]
      end
      subgraph NSDATA["ns data"]
        PG[("PostgreSQL · NodePort 30432<br/>role readonly weak password (V-07)")]
      end
      subgraph NSSTOR["ns storage"]
        MINIO[("MinIO · NodePort 30900<br/>audit webhook → Fluent Bit")]
      end
      subgraph NSMON["ns monitoring · PSA privileged"]
        FAL["Falco DaemonSet<br/>modern eBPF"]
        FB["Fluent Bit DaemonSet"]
      end
      subgraph NSSEC["ns security"]
        PROW["CronJob: Prowler · kube-bench"]
      end
      subgraph NSSOAR["ns soar"]
        SOARSA["SA soar-responder<br/>scoped containment RBAC"]
      end
    end
    ATT["vm-attacker · 10.10.10.66<br/>on demand · attack tooling"]
  end

  subgraph BUCKETS["MinIO buckets"]
    B1[("shop-invoices · private · sensitive")]
    B2[("shop-public-assets · anonymous read · intended")]
    B3[("backups · private")]
  end

  subgraph MUSERS["MinIO identities"]
    U1["svc-shop-api · rw invoices + assets"]
    U2["svc-backup · write-only backups"]
    U3["dev-alice · s3:* + PutBucketPolicy + CreateServiceAccount (V-06)"]
    U4["soar-responder · enable/disable users only"]
  end

  FE --> API
  API --> PG
  API --> MINIO
  MINIO --- B1 & B2 & B3
  MINIO --- MUSERS

  subgraph AWSO["Optional AWS account · no compute · budget alarm USD 1"]
    IAMU["IAM users /lab/* · permission boundary PfaLabBoundary"]
    ROLES["Roles: PfaLabAdmin · PfaAttackSim"]
    CT["CloudTrail trail · management events"]
    S3T[("S3 trail bucket")]
    S3L[("S3 lab-data bucket")]
    SSM["SSM SecureString parameters · standard tier"]
  end
  CT --> S3T
```
<!-- /diagram -->

### 3.1 Component catalogue

Owner: A = partner "Platform / Blue", B = partner "Lab / Red" (roadmap §6). Profile: `D` = detect, `R` = respond, `A` = attack session (§9).

| ID | Component | Zone | Runtime | Purpose | Listens on | RAM | Profiles | Owner | Provisioned by |
|---|---|---|---|---|---|---|---|---|---|
| C-01 | Windows 11 host | Z0 | bare metal | Hypervisor, firewall, Docker Desktop | — | 4 GB (OS + tools) | all | both | manual (documented) |
| C-02 | ops distro | Z0 | WSL2 Ubuntu 24.04 | Operator workstation: Ansible, kubectl, helm, mc, aws CLI, qemu-utils (Terraform runs on Windows) | — | (in WSL2 cap) | all | both | script |
| C-03 | Hyper-V switch `pfa-lab` + vEthernet 10.10.10.1 + NetNat `pfa-lab-nat` | Z1 edge | Hyper-V | Lab L2 segment; NAT only in build mode | — | — | all | B | PowerShell script |
| C-10 | vm-bastion | Z1 | Hyper-V, Ubuntu 24.04 | SSH jump host (initial-access target) | 22 | 0.75 GB (dynamic) | D R A | B | Terraform (hyperv + cloud-init) + Ansible |
| C-11 | vm-web | Z1 | Hyper-V, Ubuntu 24.04 | Legacy Nginx site + Suricata network sensor | 22, 80 | 1 GB | D A | B | Terraform (hyperv + cloud-init) + Ansible |
| C-12 | vm-k3s | Z1 | Hyper-V, Ubuntu 24.04, k3s single node | Kubernetes control plane + worker | 22, 6443, 30900, 30432 | 2.5 GB | D R A | B | Terraform (hyperv + cloud-init) + Ansible |
| C-13 | shop-frontend, shop-api | Z1 (ns shop) | k3s Deployments | Business workload generating realistic logs | ClusterIP | 0.2 GB | D R A | B | Terraform (kubernetes) |
| C-14 | ci-runner | Z1 (ns ci) | k3s Deployment | Over-privileged CI identity (V-03/V-04) | — | 0.05 GB | D R A | B | Terraform |
| C-15 | MinIO | Z1 (ns storage) | k3s StatefulSet, pinned image | S3-compatible object storage + IAM-style identities | 9000 → NodePort 30900 | 0.3 GB | D R A | B | Terraform (helm + minio provider) |
| C-16 | PostgreSQL | Z1 (ns data) | k3s StatefulSet | Database with synthetic customer data | 5432 → NodePort 30432 | 0.3 GB | D R A | B | Terraform |
| C-17 | Falco | Z1 (ns monitoring) | DaemonSet, modern eBPF | Runtime syscall detection → `/var/log/pfa/falco.json` | — | 0.25 GB | D R A | A | Terraform (helm) |
| C-18 | Fluent Bit | Z1 (ns monitoring) | DaemonSet | Normalises container logs + receives MinIO audit → `/var/log/pfa/*.json` | 8888 (ClusterIP, NetworkPolicy-restricted) | 0.05 GB | D R A | A | Terraform (helm) |
| C-19 | Prowler / kube-bench | Z1 (ns security) | CronJob | CSPM findings → `/var/log/pfa/cspm.json` | — | burst | D | B | Terraform |
| C-20 | Wazuh agents | Z1 | systemd on each VM | Logs, FIM, auditd, SCA, inventory, active response | outbound only | 0.05 GB each | all | A | Ansible |
| C-30 | wazuh.manager | Z2 | Docker, net-siem .10 | remoted, analysisd, integratord, active response, aws-s3 wodle | 1514, 1515, 55000 | 1.0 GB | D R | A | Docker Compose |
| C-31 | wazuh.indexer | Z2 | Docker, net-siem .11 | OpenSearch-based storage; heap 1 GB | 9200 (internal) | 2.0 GB | D R | A | Docker Compose |
| C-32 | wazuh.dashboard | Z2 | Docker, net-siem .12 | Visualisation | 5601 → 127.0.0.1:8443 | 0.5 GB | D R | A | Docker Compose |
| C-40 | n8n | Z3 | Docker, net-soar .10 + net-siem | SOAR playbooks, scheduled checks (DET-21) | 5678 → 127.0.0.1:5678 | 0.4 GB | D R | A | Docker Compose |
| C-41 | TheHive 5 | Z3 | Docker, net-soar .11 | Case management | 9000 → 127.0.0.1:9000 | 1.2 GB | R | A | Docker Compose |
| C-42 | Cassandra | Z3 | Docker, net-soar .12 | TheHive database | internal | 1.0 GB | R | A | Docker Compose |
| C-43 | thehive-es | Z3 | Docker, net-soar .13 | TheHive index (heap 512 MB) | internal | 0.8 GB | R | A | Docker Compose |
| C-50 | vm-attacker | Z4 | Hyper-V, Ubuntu 24.04 minimal | Stratus Red Team, Atomic, Hydra, Nmap, kubectl, mc, aws CLI | — | 0.75 GB | A | B | Terraform (hyperv + cloud-init) + Ansible |
| C-60 | AWS account (optional) | Z5 | AWS | IAM, CloudTrail trail → S3, lab S3 bucket, SSM parameters, Budgets | — | — | opt. | B | Terraform (aws) |

Exact versions and image digests are pinned in `docs/versions.md` when the lab is built (R19).

### 3.2 Workload story (why the lab looks like this)

The lab models a small fictional online shop.
- `shop-frontend` calls `shop-api`. The API stores orders in PostgreSQL and invoices in the `shop-invoices` bucket. Product images are served from `shop-public-assets`, which is public *on purpose* and baselined so it doesn't generate false positives.
- A legacy `vm-web` still serves an old site.
- Administrators reach the environment through `vm-bastion`.
- A CI system (`ci-runner`) was given far too many permissions "temporarily".

The story keeps every scenario plausible and every alert explainable to a jury.

### 3.3 Register of deliberate weaknesses (target only, never the platform)

| ID | Weakness | Where | Enables scenario / detection |
|---|---|---|---|
| V-01 | SSH password authentication on, weak password for `devops` | vm-bastion | SSH brute force → DET-01, DET-02 |
| V-02 | `devops` has NOPASSWD sudo | vm-bastion | Persistence: new user, SSH key → DET-03, DET-04 |
| V-03 | `ci-runner` ServiceAccount can list/get secrets cluster-wide, create pods, and create RoleBindings; its kubeconfig is left in `/home/devops` | vm-k3s, vm-bastion | Credential theft, K8s discovery, privilege escalation → DET-05, DET-07, DET-08, DET-19 |
| V-04 | Namespace `ci` labelled Pod Security Admission `privileged` | vm-k3s | Privileged pod, hostPath, escape primitive, miner → DET-06, DET-09, DET-10, DET-11 |
| V-05 | `dev-alice` MinIO access key stored in plaintext ConfigMap `shop-legacy-config` (ns `shop`) | vm-k3s | Access-key theft: cross-namespace read by `ci-runner` → DET-08; key reuse → DET-14 |
| V-06 | `dev-alice` policy allows `s3:*`, `PutBucketPolicy` and service-account creation | MinIO | Public bucket, exfiltration, persistence → DET-12, DET-13, DET-15 |
| V-07 | PostgreSQL role `readonly` with a weak password, exposed via NodePort | vm-k3s | DB brute force / unexpected login → DET-20 |
| V-08 | Monitoring DaemonSets deletable by anyone who gains cluster-admin | vm-k3s | Logging manipulation → DET-16, DET-21 |

Lab credentials are **generated at deploy time** (Terraform `random_password` → local `.env`), never committed, and only valid inside the isolated lab.

### 3.4 Optional AWS track resources (only after G2 + explicit "go", DEC-001)

| Resource | Purpose | Cost control |
|---|---|---|
| CloudTrail trail (management events, single region) → S3 trail bucket | Real control-plane log source (LS-14) | First copy of management events has no CloudTrail charge; S3 storage tiny; lifecycle rule deletes after 7 days |
| S3 `lab-data` bucket with synthetic files | Target for DET-A4 / exfiltration | < 1 MB |
| IAM users under path `/lab/`, roles `PfaLabAdmin`, `PfaAttackSim` | Identities to attack and to operate | IAM is free |
| SSM Parameter Store **standard** SecureString parameters | Target for DET-A6 | Standard tier free (verify at build) |
| AWS Budgets alarm USD 1 + permission boundary denying compute | Guardrail | Budgets alarms free (first ones) |
| **No** EC2, Lambda (beyond none), EKS, RDS, NAT, GuardDuty, Secrets Manager | — | Denied by permission boundary (§5.7) |

---

## 4. Network segmentation and trust boundaries

<!-- diagram: 03-network-topology -->
```mermaid
flowchart TB
  subgraph Z5["Z5 · External services · Internet"]
    direction LR
    TIAPI["AbuseIPDB · OTX"]
    TGAPI["Telegram Bot API"]
    GH["GitHub"]
    REG["Image and package registries"]
    AWSAPI["AWS APIs · optional"]
  end

  subgraph HOST["Windows 11 host · Defender Firewall · nothing exposed on Wi-Fi or LAN"]
    direction TB
    subgraph Z0["Z0 · Management · trusted"]
      direction LR
      OPS["Terraform (Windows) · WSL2 ops distro<br/>Ansible · kubectl · helm"]
      BRW["Operator browser<br/>127.0.0.1 only"]
    end
    subgraph DD["Docker Desktop · trusted platform only"]
      direction LR
      subgraph Z2["Z2 · Monitoring · net-siem 172.30.20.0/24"]
        MGR["wazuh.manager .10<br/>1514 · 1515 · 55000"]
        IDX["wazuh.indexer .11<br/>9200 internal"]
        DSH["wazuh.dashboard .12<br/>127.0.0.1:8443"]
      end
      subgraph Z3["Z3 · Response · net-soar 172.30.30.0/24"]
        N8N["n8n .10 · also on net-siem<br/>127.0.0.1:5678"]
        HIVE["thehive .11<br/>127.0.0.1:9000"]
        CAS["cassandra .12"]
        HES["thehive-es .13"]
      end
    end
    VSW["vEthernet pfa-lab 10.10.10.1<br/>Wazuh 1514/1515 published here<br/>firewall allows only .10 · .20 · .30<br/>NetNat ON in build mode only"]
  end

  subgraph SW["Hyper-V internal switch pfa-lab · 10.10.10.0/24"]
    direction LR
    subgraph Z1["Z1 · Lab targets · untrusted"]
      BAS["vm-bastion .10<br/>22"]
      WEB["vm-web .20<br/>22 · 80"]
      K3S["vm-k3s .30<br/>22 · 6443 · 30900 · 30432<br/>pods 10.42/16 · svc 10.43/16"]
    end
    subgraph Z4["Z4 · Adversary"]
      ATT["vm-attacker .66<br/>on demand"]
    end
  end

  MGR --- IDX --- DSH
  N8N --- HIVE
  HIVE --- CAS
  HIVE --- HES

  Z1 -- "TB3 · agent events 1514/1515 tcp" --> VSW
  VSW --> MGR
  Z4 -- "TB7 · attack traffic · allow-listed targets" --> Z1
  Z4 -- "blocked by host firewall" --x VSW
  Z2 <-- "TB4 · webhook 5678 · Wazuh API 55000" --> Z3
  Z3 -- "TB5 · containment · K8s API 6443 · MinIO admin 30900" --> Z1
  Z0 -- "TB2 · SSH · kubectl · Ansible" --> Z1
  BRW -- "127.0.0.1 only" --> DD
  DD -- "TB6 · HTTPS 443 outbound" --> Z5
  Z1 -. "TB1 · build mode only · NetNat" .-> REG
```
<!-- /diagram -->

### 4.1 Trust zones

| Zone | Name | Trust | Contents | Rationale |
|---|---|---|---|---|
| Z0 | Management | **Trusted** (highest) | Windows host, WSL2 ops distro, operator browser | Holds admin credentials and IaC state |
| Z1 | Lab targets | **Untrusted** (assumed compromised) | vm-bastion, vm-web, vm-k3s and everything in it | Deliberately vulnerable; isolated by the hypervisor |
| Z2 | Monitoring | **Trusted** | Wazuh manager, indexer, dashboard | Integrity of evidence must survive a lab compromise |
| Z3 | Response | **Trusted** (privileged) | n8n, TheHive + backends | Holds containment credentials |
| Z4 | Adversary | **Hostile** | vm-attacker | Simulates an external or compromised host with its own IP |
| Z5 | External | **Third party** | TI APIs, Telegram, GitHub, registries, AWS | Outbound HTTPS only, never inbound |

### 4.2 Addressing plan

| Segment | CIDR | Members |
|---|---|---|
| Hyper-V internal switch `pfa-lab` | 10.10.10.0/24 | host vEthernet .1 · vm-bastion .10 · vm-web .20 · vm-k3s .30 · vm-attacker .66 (static IPs via netplan) |
| k3s pod network | 10.42.0.0/16 | k3s default (flannel) |
| k3s service network | 10.43.0.0/16 | k3s default |
| Docker `net-siem` | 172.30.20.0/24 | manager .10 · indexer .11 · dashboard .12 · n8n (second interface) |
| Docker `net-soar` | 172.30.30.0/24 | n8n .10 · thehive .11 · cassandra .12 · thehive-es .13 |

These ranges avoid Docker's default 172.17.0.0/16 and the k3s defaults. Suricata `HOME_NET` = `[10.10.10.10,10.10.10.20,10.10.10.30]`, so the attacker (.66) is treated as external.

### 4.3 Operating modes

| Mode | NetNat `pfa-lab-nat` | Purpose |
|---|---|---|
| **Build** | ON | Package installs, image pulls (pre-pull all images), Ansible runs |
| **Run** (default for every test and the demo) | **OFF** | Lab has **no Internet egress**. Pool-domain DNS lookups and callbacks fail but are still logged. Contains R05/R06. |

### 4.4 Flow matrix (everything not listed is denied)

| # | Source | Destination | Port/proto | Purpose | Boundary | Enforced by |
|---|---|---|---|---|---|---|
| F1 | vm-bastion, vm-web, vm-k3s | 10.10.10.1 → wazuh.manager | 1514/tcp, 1515/tcp | Agent events, enrollment | TB3 | Windows Firewall rule **and WSL Hyper-V firewall rule** (DEC-016) scoped to the three source IPs; Docker publish bound to 10.10.10.1 |
| F2 | wazuh.manager | agents | (established 1514 channel) | Active response commands | TB3 | Wazuh protocol (no extra port) |
| F3 | wazuh.manager (integratord) | n8n | 5678/tcp | Alert webhook | TB4 | Docker network net-siem; shared-secret header |
| F4 | n8n | wazuh.manager | 55000/tcp | API: context, active response | TB4 | Wazuh RBAC user `n8n-responder` |
| F5 | n8n | vm-k3s | 6443/tcp | K8s API containment | TB5 | SA `soar-responder` token; host firewall outbound |
| F6 | n8n | vm-k3s | 30900/tcp | MinIO admin: disable user | TB5 | MinIO user `soar-responder` |
| F7 | n8n | TheHive | 9000/tcp | Case API | internal Z3 | TheHive API key |
| F8 | ops distro | Z1 VMs | 22/tcp, 6443/tcp | Ansible, kubectl, Terraform | TB2 | SSH keys, kubeconfig (break-glass) |
| F9 | operator browser | 127.0.0.1:8443/5678/9000 | tcp | UIs | — | Loopback binding only |
| F10 | vm-attacker | Z1 VMs | any (scenario-specific) | Attack simulation | TB7 | RoE allow-list; Suricata visibility |
| F11 | vm-attacker | 10.10.10.1 | any | — | — | **Denied**: firewall allows F1 only from .10/.20/.30 |
| F12 | wazuh.manager, n8n | Internet | 443/tcp | TI, Telegram, (optional) S3 | TB6 | Outbound only; private IPs never sent to TI |
| F13 | Z1 | Internet | any | Build only | TB1 | NetNat ON/OFF |
| F14 | MinIO pod | Fluent Bit | 8888/tcp | Audit webhook | in-cluster | NetworkPolicy: only `app=minio` may reach 8888 |
| F15 | shop pods | MinIO, PostgreSQL | 9000, 5432 | Application traffic | in-cluster | NetworkPolicies per namespace (default-deny egress in `shop`) |

### 4.5 Trust boundaries

| ID | Boundary | Crossing | Main controls | Residual risk |
|---|---|---|---|---|
| TB1 | Lab ↔ Internet | Build mode only | NetNat toggle; run mode = no egress | Operator forgets to disable NAT → checklist + Suricata egress alert |
| TB2 | Management → Lab | SSH, kubectl, Ansible | Key-only SSH for `ops`; break-glass kubeconfig stays in Z0 | Compromised host = game over (out of scope) |
| TB3 | Lab → Monitoring | Agent channel only | Enrollment password, per-agent keys, AES, firewall source scoping | Compromised agent can send forged events for *its own* host |
| TB4 | Monitoring ↔ Response | Webhook + API | Shared secret, Wazuh RBAC, Docker network | — |
| TB5 | Response → Lab | Containment APIs | Scoped identities (no cluster-admin, no MinIO root); action allow-list; kill-switch | A compromised n8n could disable lab keys / quarantine lab pods (lab-only impact) |
| TB6 | Platform → Third parties | HTTPS out | Only public IOCs sent; tokens in `.env`; rate limits | TI quota exhaustion (R20) |
| TB7 | Adversary → Lab | Attack traffic | RoE, allow-list, attacker VM on demand only | By design |

### 4.6 Two-machine variant (DEC-012)

If the binôme partner's machine is used, Z2 + Z3 move to it (Docker Compose unchanged) and the laptop keeps Z0, Z1 and Z4. F1/F3-F7 then cross the home LAN:
- publish 1514/1515 on the partner's LAN IP, firewall-scoped to the laptop's IP;
- reach the lab APIs through the laptop's LAN IP, firewall-scoped to the partner's IP;
- **on an untrusted network (campus Wi-Fi), tunnel the traffic** (WireGuard).

The single-laptop design remains the reference and the fallback.

---

## 5. Identity and access management

### 5.1 Identity planes

| Plane | Who | Principle |
|---|---|---|
| Operators (humans) | Binôme partners A and B | Named accounts where the tool supports it; break-glass admins kept in `.env` only |
| Platform service identities | Wazuh, n8n, Fluent Bit, Falco, Filebeat | Least privilege, one identity per integration, never shared |
| Lab tenant identities | shop, ci, dev-alice, devops… | Realistic, some **deliberately** over-privileged (V-xx) |
| Optional AWS | Operator role, attack-sim role, Wazuh reader, responder, `/lab/` targets | Short-lived where possible, permission boundary on everything |

### 5.2 Operators and break-glass

| Identity | System | Rights | Auth | Stored | Notes |
|---|---|---|---|---|---|
| `ops` | all VMs | sudo | SSH key (ed25519) | ops distro `~/.ssh` | Password login disabled for `ops` |
| k3s admin kubeconfig | k3s | cluster-admin | client cert | ops distro, mode 600 | Break-glass; never copied to lab VMs |
| MinIO root | MinIO | full | access/secret key | `.env` | Break-glass only; daily use via named users |
| `postgres` | PostgreSQL | superuser | password | `.env` | Break-glass |
| Wazuh `admin` (indexer + dashboard) | Wazuh | full | password (rotated from default) | `.env` | Personal `analyst-a` / `analyst-b` accounts for daily use |
| `viewer` | Wazuh dashboard | read-only | password | `.env` | For supervisor/jury demos |
| n8n owner | n8n | full | password + n8n MFA | `.env` | |
| TheHive `admin` + `analyst-a`, `analyst-b` | TheHive org `pfa-soc` | admin / analyst | password | `.env` | |

### 5.3 Platform service identities

| Identity | Used by | Permissions (scope) | Credential | Rotation |
|---|---|---|---|---|
| Agent keys (×3) | Wazuh agents | Send events for their own agent ID | per-agent key from enrollment | Re-enroll on rebuild |
| Enrollment password | Ansible | Register agents | password in `.env` | Per lab build |
| `n8n-responder` | n8n → Wazuh API | `agent:read`, `active-response:command` on lab agents only | Wazuh API user | Per lab build |
| Integratord webhook secret | Wazuh → n8n | Call one n8n webhook | shared secret header | Per lab build |
| `soar-responder` (K8s SA, ns `soar`) | n8n → K8s API | RoleBindings in `shop` and `ci` only: `networkpolicies` CRUD; `deployments/scale`, `statefulsets/scale` update; `pods`, `pods/log` get/list (evidence). **No** pod delete, **no** secrets, **no** RBAC, **no** cluster scope. | Bound SA token (time-limited, re-issued) | ≤ 24 h token |
| `soar-responder` (MinIO user) | n8n → MinIO admin API | Enable/disable users and service accounts only (exact admin actions pinned at build) | access/secret key | Per lab build |
| TheHive `n8n-svc` | n8n → TheHive | Create/update alerts and cases in org `pfa-soc` | API key | Per lab build |
| Telegram bot token | n8n | Send messages to one chat | bot token | On leak |
| `fluent-bit` SA | Fluent Bit | get/list/watch pods, namespaces (metadata enrichment) | SA token | automatic |
| `falco` SA | Falco | Per upstream chart (read-only K8s metadata) | SA token | automatic |
| AbuseIPDB / OTX keys | integration / n8n | Read-only API | API keys | On leak |

### 5.4 Kubernetes RBAC and namespaces

| Namespace | PSA level | Workloads | ServiceAccounts and rights |
|---|---|---|---|
| `shop` | baseline (enforce) | shop-frontend, shop-api | `shop-api`: **no** K8s API rights, `automountServiceAccountToken: false` |
| `ci` | **privileged** (V-04) | ci-runner | `ci-runner`: ClusterRole `ci-overprivileged`: `secrets` get/list (cluster), `pods` create, `rolebindings`/`clusterrolebindings` create (**V-03**) |
| `data` | baseline | PostgreSQL | none |
| `storage` | baseline | MinIO | none |
| `monitoring` | privileged (Falco needs it) | Falco, Fluent Bit | `falco`, `fluent-bit` (read-only) |
| `security` | baseline | Prowler, kube-bench CronJobs | `cspm-reader`: cluster read-only (no `secrets` get) |
| `soar` | restricted | none | `soar-responder` (§5.3) |

Kubernetes audit policy (on vm-k3s):
- `Metadata` level for `secrets`, `configmaps`, `pods/exec`, `pods/attach`, `pods/portforward`. Never `Request`, so **secret values are never written to logs**.
- `RequestResponse` for `rbac.authorization.k8s.io` objects.
- `Request` for `pods` create/update (shows `privileged`, `hostPath`, `hostPID`), `daemonsets`/`deployments` delete, `serviceaccounts/token`.
- `None` for health endpoints and high-volume read-only system traffic.

### 5.5 MinIO identities and bucket policies

| Identity / object | Policy | Notes |
|---|---|---|
| `svc-shop-api` | `s3:GetObject`, `s3:PutObject` on `shop-invoices/*` and `shop-public-assets/*` | Application identity |
| `svc-backup` | `s3:PutObject` on `backups/*` only | Write-only |
| `dev-alice` (V-06) | `s3:*` on `*`, admin create service account | Deliberately over-privileged; key leaked in ConfigMap (V-05) |
| `soar-responder` | admin enable/disable user only | Containment |
| `shop-public-assets` | anonymous `s3:GetObject` | **Intended** public bucket, baselined so DET-12 does not fire on it |
| `shop-invoices`, `backups` | private | DET-12 fires if made public |
| Audit | `audit_webhook` → `http://fluent-bit.monitoring:8888/minio` | Includes API name, bucket, object, access key, source IP, status |

### 5.6 Linux and database identities

| Identity | Where | Rights | Weakness |
|---|---|---|---|
| `ops` | all VMs | sudo, key-only | — |
| `devops` | vm-bastion | NOPASSWD sudo, password login | V-01, V-02 |
| `root` | all VMs | — | SSH login disabled |
| `shop_app` | PostgreSQL | CRUD on schema `shop` | — |
| `readonly` | PostgreSQL | SELECT on `shop` | V-07 weak password |
| `postgres` | PostgreSQL | superuser | break-glass |

PostgreSQL logs `log_connections`, `log_disconnections`, failed authentications and `log_statement = 'ddl'`.

### 5.7 Optional AWS IAM design

| Principal | Type | Permissions | Auth |
|---|---|---|---|
| root | account root | none used | MFA; no access keys; credentials sealed |
| `pfa-operator-a`, `pfa-operator-b` | IAM users | `sts:AssumeRole` on `PfaLabAdmin` / `PfaAttackSim` only, MFA required | Console + MFA; CLI via `assume-role` → **1 h session** |
| `PfaLabAdmin` | role | Manage lab resources under the boundary | Assumed with MFA |
| `PfaAttackSim` | role | Only what the chosen Stratus techniques need (incl. `cloudtrail:StopLogging` on the lab trail) | Assumed with MFA, per session |
| `/lab/wazuh-cloudtrail-reader` | IAM user | `s3:GetObject`, `s3:ListBucket` on the trail bucket only | Access key **created and destroyed per session by Terraform** |
| `/lab/soar-responder` | IAM user | `iam:UpdateAccessKey`, `iam:ListAccessKeys` on `arn:aws:iam::<acct>:user/lab/*` | Per-session key |
| `/lab/dev-bob` | IAM user | Deliberately over-privileged target (mirror of V-06) | Per-session key |

**Permission boundary `PfaLabBoundary`** (attached to every role and user except root). It denies compute and paid services and confines the lab to one region:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    { "Sid": "LabScopeCeiling", "Effect": "Allow",
      "Action": ["iam:*", "sts:*", "s3:*", "cloudtrail:*", "ssm:GetParameter*", "ssm:PutParameter",
                 "ssm:DescribeParameters", "ssm:DeleteParameter", "budgets:ViewBudget"],
      "Resource": "*" },
    { "Sid": "DenyComputeAndPaid", "Effect": "Deny",
      "Action": ["ec2:RunInstances", "ec2:StartInstances", "lambda:CreateFunction", "eks:*", "ecs:*",
                 "rds:*", "lightsail:*", "sagemaker:*", "secretsmanager:CreateSecret",
                 "guardduty:*", "ec2:CreateNatGateway"],
      "Resource": "*" },
    { "Sid": "OneRegion", "Effect": "Deny",
      "NotAction": ["iam:*", "sts:*", "budgets:*", "s3:ListAllMyBuckets"],
      "Resource": "*",
      "Condition": { "StringNotEquals": { "aws:RequestedRegion": "eu-west-3" } } }
  ]
}
```

A boundary only caps permissions; identity policies still grant the minimum. The region is a placeholder to confirm at activation.

---

## 6. Log collection and processing (L2 → L3)

<!-- diagram: 04-log-pipeline -->
```mermaid
flowchart LR
  subgraph SRC["Log sources"]
    S1["LS-01 auth.log · syslog<br/>all VMs"]
    S2["LS-02 auditd<br/>all VMs"]
    S3["LS-03 FIM · SCA · inventory<br/>Wazuh syscheck"]
    S4["LS-04 Nginx access · error<br/>vm-web"]
    S5["LS-05 Suricata eve.json<br/>vm-web"]
    S6["LS-06 kube-apiserver audit.log<br/>vm-k3s"]
    S7["LS-07 Falco events"]
    S8["LS-10 MinIO audit webhook"]
    S9["LS-08 CoreDNS · LS-09 apps<br/>LS-11 PostgreSQL · container stdout"]
    S10["LS-13 Prowler · kube-bench JSON"]
    S12["LS-15 CloudTrail dataset replay<br/>fallback"]
    S11["LS-14 CloudTrail in S3<br/>LS-18 S3 access logs<br/>optional AWS track"]
    S14["LS-19 ufw block log<br/>all VMs"]
  end

  subgraph COL["Normalisation on vm-k3s · hostPath /var/log/pfa"]
    FB["Fluent Bit<br/>http input :8888 · tail CRI · JSON out"]
    F1["minio-audit.json"]
    F2["containers.json"]
    F3["falco.json"]
    F4["cspm.json"]
    F5["cloudtrail-replay.json"]
  end

  AGT["Wazuh agents<br/>logcollector · syscheck · audit"]

  subgraph MGRB["Wazuh manager"]
    RM["remoted :1514<br/>AES-encrypted agent channel"]
    WOD["aws-s3 wodle · optional"]
    ANA["analysisd<br/>pre-decoding → decoders → rules"]
    S13["LS-12 agent status<br/>manager self-monitoring"]
    INT["integratord"]
    ARX["active response"]
    FBT["Filebeat · bundled"]
  end

  subgraph IDXB["Wazuh indexer"]
    IA[("wazuh-alerts-*<br/>ISM delete after 7 days")]
    IR[("wazuh-archives-*<br/>optional · 3 days")]
  end

  DSH["Wazuh dashboard<br/>health · SOC · ATT&CK"]

  S8 --> FB --> F1
  S9 --> FB
  FB --> F2
  S7 --> F3
  S10 --> F4
  S12 --> F5
  S1 & S2 & S3 & S4 & S5 & S6 & S14 --> AGT
  F1 & F2 & F3 & F4 & F5 --> AGT
  AGT --> RM --> ANA
  S11 --> WOD --> ANA
  S13 --> ANA
  ANA --> INT
  INT -- "LS-16 TI enrichment event" --> ANA
  ANA --> ARX
  ANA -- "alerts.json" --> FBT --> IA
  ANA -. "archives.json" .-> FBT -.-> IR
  IA --> DSH
```
<!-- /diagram -->

### 6.1 Log source inventory

The per-detection mapping is in [log-source-matrix.csv](log-source-matrix.csv).

| ID | Source | Producer | Collected by | Path / channel | Format | Decoder | Cloud equivalent |
|---|---|---|---|---|---|---|---|
| LS-01 | Linux auth/syslog | sshd, sudo, systemd | Wazuh agent (all VMs) | `journald` / `/var/log/auth.log` | syslog | built-in | — (OS level) |
| LS-02 | auditd | Linux audit | Wazuh agent | `/var/log/audit/audit.log` | audit | built-in | — |
| LS-03 | FIM, SCA, inventory | Wazuh syscheck / SCA / syscollector | Wazuh agent | module | Wazuh | built-in | CWPP integrity |
| LS-04 | Nginx access/error | Nginx | agent vm-web | `/var/log/nginx/*.log` | combined | built-in | ALB / WAF logs |
| LS-05 | Suricata EVE | Suricata | agent vm-web | `/var/log/suricata/eve.json` | JSON | built-in JSON | VPC Flow Logs + IDS |
| LS-06 | Kubernetes API audit | kube-apiserver (k3s) | agent vm-k3s | `/var/lib/rancher/k3s/server/logs/audit.log` | JSON | JSON + custom rules | **CloudTrail** for the cluster control plane |
| LS-07 | Falco | Falco (eBPF) | agent vm-k3s | `/var/log/pfa/falco.json` | JSON | JSON | GuardDuty runtime / CWPP |
| LS-08 | CoreDNS query log | CoreDNS (`log` plugin) | Fluent Bit → agent | `/var/log/pfa/containers.json` | JSON (normalised) | custom | Route 53 Resolver query logs |
| LS-09 | Application logs | shop-api, shop-frontend | Fluent Bit → agent | `/var/log/pfa/containers.json` | JSON | custom | CloudWatch Logs |
| LS-10 | MinIO audit | MinIO audit webhook | Fluent Bit (http :8888) → agent | `/var/log/pfa/minio-audit.json` | JSON | **custom** (SP-3) | **CloudTrail data + management events for S3/IAM** |
| LS-11 | PostgreSQL log | PostgreSQL | Fluent Bit → agent | `/var/log/pfa/containers.json` | JSON | custom | RDS logs |
| LS-12 | Wazuh internal | agents, manager | manager | internal | Wazuh | built-in | — |
| LS-13 | CSPM findings | Prowler (OCSF JSON), kube-bench | agent vm-k3s | `/var/log/pfa/cspm.json` | JSON | custom | Security Hub / CSPM |
| LS-14 | AWS CloudTrail | AWS | Wazuh aws-s3 wodle | S3 trail bucket (pull, 5 min interval) | JSON | built-in AWS | (native) |
| LS-15 | CloudTrail dataset replay | public dataset (e.g. flaws.cloud) | agent vm-k3s | `/var/log/pfa/cloudtrail-replay.json` | JSON, wodle-compatible envelope | built-in AWS (to verify) | (native, historical) |
| LS-16 | TI enrichment | AbuseIPDB integration | manager (integration → queue) | internal | JSON | custom | — |
| LS-18 | AWS S3 server access logs (optional track) | S3 (lab-data bucket) | Wazuh aws-s3 wodle (`server_access` type) | trail bucket `s3-access-logs/lab-data/` | space-delimited text | built-in AWS | (native) |
| LS-19 | Guest firewall blocks | ufw on every VM (`logging low`) | Wazuh agent | kernel log (`[UFW BLOCK]`) | syslog | built-in / custom | Security-group / NACL deny logs |
| LS-17 | Source heartbeat | n8n scheduled query on the indexer (last event per source) | n8n → Wazuh API / log | `/var/log/pfa/heartbeat.json` on vm-k3s via webhook, or n8n alert | JSON | custom | CloudWatch "missing data" alarms |

### 6.2 Processing conventions

- **Time.** All VMs run chrony with Hyper-V time sync; every log is stored in **UTC**. MTTD = `alert.timestamp − attack.start` (UTC) from the attack scenario files.
- **JSON first.** Every non-native source is normalised to one JSON object per line before the agent reads it. Wazuh's JSON decoder extracts fields; custom decoders only add `pfa.source` and type tags.
- **Field naming.** Custom fields live under `data.*` as decoded. Rule documentation names fields in an ECS-like style (`source.ip`, `user.name`, `cloud.service`) so the Sigma files stay portable.
- **Retention (disk budget ≤ 30 GB).** `wazuh-alerts-*` kept 7 days; `wazuh-archives-*` disabled by default and enabled for 3 days only during attack campaigns (needed to count false negatives and FPs); `/var/log/pfa/*` rotated daily, 3 files kept.
- **Integrity.** The agent → manager channel is encrypted and authenticated. Files under `/var/log/pfa` are root-owned with mode 640. Tampering on vm-k3s is itself a detection target (DET-16, DET-21, FIM on `/var/log/pfa` config).

---

## 7. Detection and analysis (L4)

<!-- diagram: 05-detection-workflow -->
```mermaid
flowchart TD
  subgraph RT["Runtime detection path · Wazuh manager"]
    E["Event received"] --> D{"Decoder matches?"}
    D -- "no" --> ARC["Archived only · no alert"]
    D -- "yes" --> R["Atomic rule evaluation<br/>fields · regex · CDB lists"]
    R --> C{"Correlation rule?<br/>frequency · timeframe<br/>if_matched_sid · same_srcip"}
    C -- "threshold reached" --> CA["Correlated alert"]
    C -- "single event" --> AA["Atomic alert"]
    CA & AA --> TI1{"IOC in OTX CDB list?"}
    TI1 -- "yes" --> UP1["Raise level · tag TI"]
    TI1 -- "no" --> LV
    UP1 --> LV{"Alert level"}
    LV -- "0-6 low" --> IDX[("Indexed · dashboards only")]
    LV -- "7-9 medium" --> PUB{"Public source IP?"}
    PUB -- "yes" --> ABU["AbuseIPDB lookup<br/>custom integration · cached"]
    ABU --> ENR["Enrichment event (LS-16)<br/>DET-18 alert · never blocks"]
    ENR --> LV
    PUB -- "no" --> IDX
    LV -- "10-12 high" --> HI["integratord → n8n<br/>case + notification"]
    LV -- "13-15 critical" --> CR["integratord → n8n<br/>playbook with containment"]
    HI --> IDX
    CR --> IDX
    R -- "DET-01 · DET-02" --> AR["Active response<br/>firewall-drop 600 s · host whitelisted"]
  end

  subgraph ENG["Detection engineering lifecycle · detection-as-code"]
    T1["Threat model entry · ATT&CK technique"] --> T2["Sigma rule<br/>rule.sigma.yml"]
    T2 --> T3["Wazuh XML rule + decoder"]
    T3 --> T4["Positive and negative test logs"]
    T4 --> T5["CI: sigma check · XML lint · wazuh-logtest"]
    T5 --> T6["Deploy to manager"]
    T6 --> T7["Purple-team detonation<br/>Stratus · Atomic · scripts"]
    T7 --> T8{"Alert fired<br/>with acceptable FP?"}
    T8 -- "no" --> T3
    T8 -- "yes" --> T9["Document · ATT&CK layer · DET status = validated"]
  end

  T6 -. "ruleset" .-> R
```
<!-- /diagram -->

### 7.1 Severity model

| Wazuh level | Tier | Handling |
|---|---|---|
| 0-6 | Low / informational | Indexed, dashboards only |
| 7-9 | Medium | Indexed; AbuseIPDB enrichment if the source IP is public; daily digest to Telegram |
| 10-12 | High | n8n: TheHive case + Telegram; containment needs **analyst approval** |
| 13-15 | Critical | n8n: TheHive case + Telegram + **automatic containment** if the playbook allows it |

### 7.2 Rule conventions
- Custom rule IDs (Wazuh reserves 100000+ for users): ingestion, visibility and tuning rules **100100-100199** (`config/siem/wazuh/rules/`); detections **101000-101999**, one block of ten per detection: DET-NN → `1010NN0`-`1010NN9` (e.g. DET-07 → 101070-101079), AWS DET-An → `1019n0`-`1019n9`. Revised in Sprint 7: the first plan (`1001xx`) collided with the Sprint 4-6 ingestion rules ([detection-engineering.md](detection-engineering.md) F1).
- Every rule carries `<mitre><id>Txxxx</id></mitre>`, a `pfa_det` group tag, and a description that starts with the DET ID.
- Layout per detection: `detections/metadata/DET-xx.yml` (source of truth), `detections/rules/sigma/DET-xx.yml`, `detections/rules/wazuh/DET-xx.xml`, `tests/detections/DET-xx/{positive,negative}.*` (see `detections/README.md`).

### 7.3 Detection catalogue (summary; full mapping in the CSV)

| DET | Detection | ATT&CK | Threat | Primary source |
|---|---|---|---|---|
| DET-01 | SSH brute force (≥ 8 failures / 2 min / same source) | T1110.001 | TM-02 | LS-01 |
| DET-02 | Successful SSH login after a brute-force burst (correlation) | T1078, T1110.001 | TM-01, TM-02 | LS-01 |
| DET-03 | New local user or sudo/admin group change | T1136.001, T1098 | TM-01 | LS-01, LS-02 |
| DET-04 | `authorized_keys`, sudoers or kubeconfig file accessed/modified | T1098.004, T1552.001 | TM-01, TM-02 | LS-03, LS-02 |
| DET-05 | `kubectl exec`/`attach` into a pod by a non-admin identity | T1609 | TM-04 | LS-06 |
| DET-06 | Privileged / hostPath / hostPID pod created | T1610, T1611 | TM-05 | LS-06 |
| DET-07 | (Cluster)RoleBinding to `cluster-admin` or wildcard role | T1098.006 | TM-01 | LS-06 |
| DET-08 | Secrets listed or read by a ServiceAccount outside its namespace | T1552.007 | TM-02 | LS-06 |
| DET-09 | Interactive shell spawned in a container | T1059.004, T1609 | TM-05 | LS-07 |
| DET-10 | Crypto-miner behaviour: miner process name or pool-domain DNS lookup | T1496.001 | TM-05 | LS-07, LS-08, LS-05 |
| DET-11 | Container escape primitive (nsenter, host mount, `/proc/1/root` access) | T1611 | TM-05 | LS-07 |
| DET-12 | Private bucket made public (bucket policy / anonymous access set) | T1530 | TM-03, TM-06 | LS-10 |
| DET-13 | Mass object download (≥ 50 GetObject / 1 min / same key) | T1530 | TM-06 | LS-10 |
| DET-14 | Access key used from an unexpected source IP (per-key expected-sources CDB list) | T1078.004 | TM-02, TM-04, TM-06 | LS-10 |
| DET-15 | New access key / service account created for an existing user | T1098.001, T1136.003 | TM-01 | LS-10, LS-06 |
| DET-16 | Logging or monitoring component disabled (DaemonSet deleted, audit config changed, agent stopped) | T1562.001, T1562.008 | TM-07 | LS-06, LS-12, LS-10 |
| DET-17 | Network scan against lab hosts | T1046 | TM-04 | LS-05 |
| DET-18 | Connection from an IP on a TI list | T1071 + TI | TM-04 | LS-01/04/05 + LS-16 |
| DET-19 | Burst of forbidden (403) K8s API or AccessDenied MinIO calls (enumeration) | T1613, T1069, T1087 | TM-04 | LS-06, LS-10 |
| DET-20 | PostgreSQL brute force or login by an unexpected role/source | T1110, T1078 | TM-02, TM-06 | LS-11 |
| DET-21 | Log source silence: no events from a critical source for 10 min | T1562.001 (impact) | TM-07 | LS-17 |
| DET-A1 | CloudTrail `StopLogging` / `DeleteTrail` / `UpdateTrail` | T1562.008 | TM-07 | LS-14 |
| DET-A2 | `CreateUser` / `CreateAccessKey` / `CreateLoginProfile` for another user | T1136.003, T1098.001 | TM-01 | LS-14 |
| DET-A3 | Admin policy attached (`AttachUserPolicy` / `PutUserPolicy` with `*:*`) | T1098.003 | TM-01 | LS-14 |
| DET-A4 | Bucket made public or shared cross-account (`PutBucketPolicy` / `PutBucketAcl` / public-access block removed) | T1530, T1537 | TM-03, TM-06 | LS-14 |
| DET-A5 | Burst of `AccessDenied` on List/Get/Describe (enumeration) | T1087.004, T1580 | TM-04 | LS-14 |
| DET-A6 | Bulk `GetParameter(s)` with decryption | T1555.006 | TM-02 | LS-14 |

That gives 21 local + 6 AWS candidates against a requirement of ≥ 15. All six PFA Phase 3 techniques are covered locally (see [threat-model.md](threat-model.md) §6).

### 7.4 Threat intelligence
- **OTX:** a daily n8n job pulls IOCs (IPs, domains) from selected OTX pulses into Wazuh **CDB lists** (`etc/lists/otx-ip`, `otx-domain`). Lookups happen offline and instantly.
- **AbuseIPDB:** a custom integration for **public** IPs only, with results cached 24 h. It emits an enrichment event (LS-16); DET-18 alerts on a malicious reputation. **Built in Sprint 9** ([threat-intelligence.md](threat-intelligence.md)); an external score never triggers active response (DEC-018).
- **Demo-safe TI:** the lab has no public IPs, so DET-18 is validated with **injected test events** containing a listed IP. The lab is never given a real third-party IP.

### 7.5 Posture (CSPM)
Weekly (and on demand) Prowler (Kubernetes provider, plus the AWS provider on the optional track) and kube-bench run as CronJobs. Findings reach Wazuh (LS-13). Each deliberate weakness V-xx should appear as a finding, which gives a "prevention vs detection" comparison for the report.

---

## 8. Incident response (L5)

<!-- diagram: 06-incident-response -->
```mermaid
sequenceDiagram
  autonumber
  participant ATT as Attacker vm-attacker
  participant TGT as Lab target
  participant SEN as Agent or sensor
  participant WZ as Wazuh manager
  participant N8 as n8n SOAR
  participant TI as AbuseIPDB · OTX
  participant TH as TheHive
  participant TG as Telegram analyst
  participant CT as Containment target

  ATT->>TGT: Attack step, e.g. stolen key then mass download
  TGT->>SEN: Log, audit or syscall event
  SEN->>WZ: Event over 1514/tcp
  WZ->>WZ: Decode, match rule, correlate, level
  opt PB-02 SSH brute force: native active response
    WZ->>SEN: firewall-drop source IP for 600 s
  end
  WZ->>N8: integratord webhook, level 10 or more, shared secret
  N8->>WZ: Fetch context via Wazuh API
  N8->>TI: Reputation of public IPs only, cached
  TI-->>N8: Score and tags
  N8->>TH: Create alert and case with TTPs and observables
  N8->>TG: Notify with summary and case link
  alt Critical and playbook allows auto-containment
    N8->>CT: Contain: disable key, quarantine pod or scale to 0
    CT-->>N8: Result
  else High: analyst approval required
    TG->>N8: Analyst approves
    N8->>CT: Contain
    CT-->>N8: Result
  end
  N8->>TH: Add actions and evidence to case
  N8->>TG: Confirm containment
  Note over TH,TG: Analyst handles eradication, recovery and lessons learned (NIST SP 800-61)
```
<!-- /diagram -->

### 8.1 Playbooks

| ID | Playbook | Triggers | Enrichment | Containment (automatic if critical) | Rollback |
|---|---|---|---|---|---|
| PB-01 | Compromised access key | DET-14, DET-15, DET-13, DET-12 (+ DET-A2/A6 on the AWS track) | Key owner, recent API calls, source IP reputation | Disable the MinIO user / service account (AWS: `UpdateAccessKey Inactive`); revert the bucket policy if DET-12 fired | Re-enable via n8n "restore" workflow |
| PB-02 | SSH brute force → login | DET-01, DET-02, DET-18 | IP reputation, account, sudo activity after login | Wazuh active response `firewall-drop` (600 s), never on DET-18 alone (DEC-018); on DET-02: lock `devops` account | Automatic expiry; unlock workflow |
| PB-03 | Malicious container (miner / escape) | DET-09, DET-10, DET-11, DET-06 | Pod, namespace, image, SA, node | Apply deny-all `NetworkPolicy` to the pod's labels + scale the owning Deployment to 0 | Delete the policy, scale back |
| PB-04 *(optional)* | Logging tampering | DET-16, DET-21, DET-A1 | Which source, who, when | Re-apply monitoring manifests from Git; re-enable the trail | — |

All playbooks are documented in NIST SP 800-61 phases in `playbooks/` (S6).

### 8.2 Response safety rails
- **Containment allow-list:** n8n refuses any target outside the lab: namespaces `shop`/`ci`, MinIO users except root and `svc-*` platform users, agents 001-003. **10.10.10.1 and the platform are never contained** (also whitelisted in Wazuh active response).
- **Kill-switch:** one n8n variable (`CONTAINMENT_ENABLED=false`) turns every action into a dry run.
- **Idempotent and logged:** every action is recorded in the TheHive case and in the n8n execution log, which covers repudiation.
- **Rate limit:** at most one containment per target per 10 min; Telegram messages are batched in a flood.

---

## 9. Capacity and deployment profiles

| Component | detect | respond | attack session |
|---|---|---|---|
| Windows + browser + IDE | 4.0 | 4.0 | 4.0 |
| Wazuh manager + indexer + dashboard | 3.5 | 3.5 | 3.5 |
| n8n | 0.4 | 0.4 | 0.4 |
| TheHive + Cassandra + ES | — | 3.0 | (3.0 in E2E demo) |
| vm-bastion (dynamic memory) | 0.75 | 0.75 | 0.75 |
| vm-web | 1.0 | — (off) | 1.0 |
| vm-k3s (k3s + MinIO + PG + Falco + FB + apps) | 2.5 | 2.5 | 2.5 |
| vm-attacker | — | — | 0.75 |
| **Total (GB)** | **12.2** | **14.2** | **12.9 / 15.9 E2E** |

- WSL2 is capped in `.wslconfig` (memory = 6 GB), and Hyper-V dynamic memory is set on the VMs.
- **The full end-to-end demo (attack + respond profile) does not fit comfortably on 16 GB.** Options, in order:
  1. Two-machine variant (§4.6).
  2. Stop vm-web during the E2E demo (−1 GB → ~14.9 GB).
  3. Replace TheHive with DFIR-IRIS (−1.5 GB).

  Spike SP-4 measures the real numbers.

---

## 10. Infrastructure-as-code ownership

| Layer / object | Tool | Repo path |
|---|---|---|
| Hyper-V switch | Terraform `terraform_data` → `Set-LabHostNetwork.ps1` (DEC-015) | `infra/terraform/modules/hyperv-lab-network` |
| Host IP, NetNat, firewall rules | PowerShell script called by Terraform (`terraform_data`) | `infra/host/Set-LabHostNetwork.ps1` |
| VMs (bastion, web, k3s, attacker) | Terraform `terraform_data` → `Set-LabVm.ps1` + cloud-init seed VHDX (DEC-014, DEC-015) | `infra/terraform/modules/hyperv-vm`, `envs/lab` |
| OS config, users, sshd, auditd, chrony, Wazuh agents, Suricata, k3s install + audit policy | Ansible | `infra/ansible/` |
| K8s namespaces, RBAC, PSA labels, NetworkPolicies | Terraform (kubernetes) | `infra/terraform/envs/k8s-baseline` |
| K8s workloads, Falco/Fluent Bit (Helm), CronJobs | Terraform (kubernetes, helm) | `infra/terraform/envs/` (later sprint) |
| MinIO users, policies, buckets | Terraform (minio provider) | `infra/terraform/envs/` (later sprint) |
| Optional AWS | Terraform (aws) | `infra/terraform/envs/aws` |
| Wazuh, n8n, TheHive | Docker Compose (profiles `detect`, `respond`) | `infra/docker/` |
| Rules, decoders, CDB lists, integrations | Compose mounts / Ansible | `detections/rules/wazuh/`, `config/siem/` |
| Collector configs (agent groups, audit policy, Falco, Fluent Bit, Suricata) | Ansible / Helm values | `config/collectors/` |
| n8n workflows | JSON exports | `playbooks/` |
| Dashboards | Saved-object exports | `config/dashboards/` |

---

## 11. Architectural limitations

| # | Limitation | Consequence | Mitigation / how it's reported |
|---|---|---|---|
| AL-01 | **Emulated cloud control plane.** K8s audit + MinIO audit are not CloudTrail; no real VPC, IAM conditions, SCPs, or managed services. | Rules show the *method*; portability to AWS has to be argued | Optional AWS track (LS-14) or dataset replay (LS-15); mapping table cloud ↔ local |
| AL-02 | **No public IPs in the lab.** | Geo/"impossible travel"/TI detections cannot be triggered live | Injected test events, clearly labelled; replayed CloudTrail has real IPs |
| AL-03 | **CloudTrail delivery latency** (minutes) + 5-minute S3 polling | AWS-track MTTD in minutes, not seconds | Measured and reported separately from local MTTD |
| AL-04 | **Single-node, non-HA SIEM**, 7-day retention | No resilience, no long-term hunting | Stated as lab scale; HA design discussed in the report |
| AL-05 | **Collection in the untrusted zone.** Falco and Fluent Bit run inside the target cluster; a cluster-admin attacker can disable them. | Blind spots after escalation | Audit log read by the host agent (outside K8s); DET-16 + DET-21 silence detection; FIM on configs |
| AL-06 | **Network sensor on a target.** Suricata runs on vm-web and sees mainly vm-web traffic (port mirroring of the other VMs is an optional enhancement). | Partial network visibility; a vm-web compromise blinds the sensor | Port mirroring (SHOULD); host-level agent logs as complement |
| AL-07 | **Host is a single point of trust.** Hyper-V, Docker Desktop and the management zone share one Windows host. | Host compromise defeats every boundary | Out of scope; no attack tooling on the host (RoE) |
| AL-08 | **RAM ceiling** (§9) | Not every optional tool can run at once; the E2E demo is tight | Profiles; two-machine variant; DFIR-IRIS fallback |
| AL-09 | **Wazuh rule language** (no joins across arbitrary sources, limited stateful logic) | Complex behavioural detections (impossible travel, peer-group baselines) are hard | Frequency/sequence correlation; n8n scheduled analytics; optional ML notebook |
| AL-10 | **Unmaintained MinIO community build** | Known unpatched CVEs | Internal-only target, pinned digest, documented; SeaweedFS fallback |
| AL-11 | **Sigma → Wazuh translation is manual** | Risk of semantic drift between the two | Per-rule tests; Sigma kept as the specification |
| AL-12 | **Response containment is lab-scoped and simplistic** (no forensics capture before containment) | Evidence may be lost on scale-to-0 | Playbook step "capture pod spec + logs to the case" before containment |

---

## 12. Open spikes (run first when the build starts; time-boxed)

| Spike | Question | Fallback |
|---|---|---|
| SP-2 (revised) | Can Docker Desktop publish Wazuh 1514/1515 on 10.10.10.1 and can n8n reach 10.10.10.30? Does the Windows Firewall scoping by source IP work? | Run the Wazuh manager in a small Hyper-V VM on the switch |
| SP-3 | Does the MinIO audit webhook provide API name, bucket, key, source IP, status, user agent? | SeaweedFS |
| SP-4 | Real RAM per profile | §9 options |
| SP-5 (new) | Can a CloudTrail record replayed through a file trigger Wazuh's built-in AWS rules (wodle-compatible envelope)? | Custom AWS rules keyed on the raw CloudTrail fields |
| SP-6 (Sprint 3) | Does the `taliesins/hyperv` provider build the CIDATA seed ISO and Gen 2 Secure Boot VMs from the Ubuntu cloud image on this host, and is ufw present in the image? | Vagrant (DEC-004 path) or PowerShell `New-VM` scripts. **Result 2026-12-16:** provider path failed; PowerShell path adopted (DEC-015) |
| ~~SP-1~~ | ~~Falco on the WSL2 kernel~~ | Closed by DEC-013 (standard Ubuntu kernel) |

---

## 13. Traceability

| Requirement | Section |
|---|---|
| OBJ-02, DEL-02 | whole document |
| ARC-01, PH1-01 | §3 |
| PH1-05 (network diagram) | §4 |
| PH1-02 (IAM best practices) | §5 |
| ARC-02a/b/c, PH2-01..07, PH1-03 | §6, log-source-matrix.csv |
| ARC-04a/b/c, PH3-03/04/06 | §7 |
| ARC-05a-d, PH5-01..06, DEL-07 | §8 |
| CON-09 | §9 |
| DEL-03 | §10 |
