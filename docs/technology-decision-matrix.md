# Technology Decision Matrix

> **Status**: PROPOSED (Sprint 0), 2026-12-15. Awaiting student approval.
> Time-sensitive facts (prices, licences, versions) were checked on 2026-12-15. Section 7 lists their sources and what is still unverified.
> Decisions are recorded in [decision-log.md](decision-log.md). Scope: [project-scope.md](project-scope.md).

---

## 1. Method

### 1.1 Knock-out criteria (pass/fail, applied before scoring)

| KO | Criterion | Why |
|----|-----------|-----|
| KO-1 | The **mandatory** scope is achievable at **USD 0** without assuming credits | Student constraint CON-07 |
| KO-2 | Runs on the available hardware: **one laptop, 16 GB RAM, ~94 GB free disk, Windows 11 + Hyper-V/WSL2** | Host inspection (CON-09) |

An option that fails a KO criterion can still be used as an **optional** extension. It cannot be the foundation.

### 1.2 Weighted criteria (score 1 = poor … 5 = excellent)

| Criterion | Weight | What "5" means |
|---|---|---|
| Cost | **25 %** | Guaranteed $0, no card, no risk of an overrun |
| Complexity (inverse) | **15 %** | Fast to set up and operate on this laptop; few moving parts |
| Security | **10 %** | Safe for the student: no exposed accounts or keys, lab isolated, a mistake has a small blast radius |
| Integration | **20 %** | Native fit with the rest of the stack (collectors, SIEM, attack tools, SOAR) |
| Documentation | **10 %** | Official docs + community + academic material |
| Academic demonstration value | **20 %** | Shows *cloud* threat detection convincingly to a jury; maps to the PFA wording |

Weighted score = Σ(weight × score), with a maximum of 5.00.

---

## 2. Cloud / lab platform

### 2.1 Options

| Option | Description |
|---|---|
| **P1: AWS (Free plan / AWS Academy)** | Whole lab in AWS: VPC, EC2, EKS or k3s on EC2, S3, RDS, IAM. New accounts get up to $200 in credits on a 6-month Free plan *if eligible*. AWS Academy Learner Lab only if the school is a member. |
| **P2: Azure for Students** | Whole lab in Azure: $100 credit for 12 months, no card, requires an academic e-mail, "while supplies last". The subscription is disabled when the credit runs out. |
| **P3: OpenStack (local)** | DevStack/Kolla on the laptop or nested in Hyper-V. |
| **P4: Proxmox (local)** | Proxmox VE as the private-cloud hypervisor (bare metal, or nested in Hyper-V). |
| **P5: Hybrid local-first (recommended)** | Mandatory lab on the laptop (Hyper-V VMs + k3s + S3-compatible store + PostgreSQL). **Optional** real cloud control plane on AWS (IAM + CloudTrail + one S3 bucket, no compute). Fallback: replay of public CloudTrail datasets. |

### 2.2 Knock-out check

| Option | KO-1 ($0 guaranteed) | KO-2 (fits laptop) | Result |
|---|---|---|---|
| P1 AWS | ❌ Depends on credits/eligibility. Compute (EC2, EKS ≈ $0.10/h control plane, NAT) burns credits fast. | ✅ | **Optional extension only** |
| P2 Azure Students | ❌ Depends on a credit offer (finite, supply-limited) | ✅ | **Optional extension only** |
| P3 OpenStack | ✅ | ❌ An all-in-one OpenStack needs roughly 8-16 GB on its own, leaving nothing for the SIEM. Nested virtualisation on Hyper-V adds fragility. | **Rejected** |
| P4 Proxmox | ✅ | ❌ Needs a dedicated bare-metal machine. Nested in Hyper-V it works but doubles the virtualisation overhead on 16 GB. | **Rejected unless a 2nd machine exists** |
| P5 Hybrid | ✅ Mandatory part is local; the cloud part uses only no-charge services and is optional | ✅ With Compose profiles (see scope §6.1) | **Pass** |

### 2.3 Weighted scoring (for transparency, including KO-failed options)

| Criterion (weight) | P1 AWS | P2 Azure Students | P3 OpenStack | P4 Proxmox | **P5 Hybrid** |
|---|---|---|---|---|---|
| Cost (25 %) | 2 | 3 | 5 | 5 | **5** |
| Complexity (15 %) | 4 | 3 | 1 | 2 | **3** |
| Security (10 %) | 3 | 4 | 4 | 4 | **4** |
| Integration (20 %) | 5 | 3 | 2 | 2 | **4** |
| Documentation (10 %) | 5 | 4 | 3 | 4 | **4** |
| Academic value (20 %) | 5 | 4 | 3 | 2 | **4** |
| **Weighted total** | **3.90** | **3.40** | **3.10** | **3.15** | **4.10** |

**Score rationale**

- **P1 AWS**: Best integration: Wazuh's AWS module, CloudTrail, and almost every attack tool in the PFA (Stratus Red Team, Pacu, CloudGoat, flaws.cloud, Prowler) is AWS-first. Best academic value. But cost is not guaranteed: eligibility is unknown, credits are finite, and compute burns them. Security is 3 because a real account with access keys on a laptop is a credential-leak risk. AWS Academy Learner Lab is limited to a few regions and has restricted IAM; the exact restrictions could not be confirmed (§7).
- **P2 Azure for Students**: No card needed and a hard stop when credit runs out (good for safety). However, the Azure attack tooling and Wazuh integration are thinner, and the PFA's named techniques and tools are AWS-centric. The offer is "while supplies last".
- **P3 OpenStack**: Most realistic "private cloud" (Keystone IAM, Swift object storage, CADF audit events). But it is a project in itself and cannot co-exist with a SIEM on 16 GB. It also has few cloud attack tools.
- **P4 Proxmox**: Easy hypervisor, but it is *virtualisation*, not a cloud. There is no IAM-for-workloads, object-storage API or control-plane audit trail comparable to CloudTrail, so the PFA's cloud techniques barely apply.
- **P5 Hybrid**: Cost is guaranteed at 5 because only the optional part touches a cloud, and only through no-charge services. Integration is 4: Wazuh agents, K8s audit, Falco and Suricata all integrate natively, and the object-store audit needs one custom decoder. Academic value is 4, not 5, because real CloudTrail is optional. With track O1 enabled it is effectively 5.

### 2.4 Sensitivity check

The ranking between P1 (AWS) and P5 (hybrid) depends almost entirely on how much cost matters:

- With the other weights scaled proportionally, **P5 beats P1 whenever the cost weight is above ~20 %**. Below that, P1 wins (e.g. cost at 10 %: P1 4.28 vs P5 3.92).
- If academic value rises to 30 % by taking 10 points from cost (cost 15 %), **P1 wins** at 4.20 vs 4.00.
- **Conclusion:** P1 is the better *pure* PFA platform if money is no object. The scoring is not what eliminates it. KO-1 does: the student's hard constraint ("do not assume free credits"). P5 is the best option that respects that constraint. If credits do become available (Free plan eligibility, AWS Academy through the school), the hybrid design switches the AWS track on without a rebuild, which recovers most of P1's academic value.

### 2.5 Why AWS (not Azure) for the optional cloud track

1. Every attack tool named in the PFA (Stratus Red Team, Pacu, CloudGoat, flaws.cloud) targets AWS.
2. The ATT&CK Cloud techniques listed in Phase 3 map one-to-one to CloudTrail events.
3. Wazuh's AWS module (CloudTrail from S3) is its most mature cloud integration.
4. Public real-world CloudTrail datasets exist for the no-account fallback.
5. IAM, CloudTrail event history and the first trail of management events are no-charge features. The design uses **no compute**, so even a non-Free-plan account would cost cents.

Azure for Students remains the backup (O7) if AWS eligibility fails and the student has an academic e-mail.

---

## 3. SIEM / detection platform

### 3.1 Options

| Option | Description |
|---|---|
| **S1: Wazuh** (4.14.x; pin the exact version in S1) | Open-source XDR/SIEM. Manager (analysis, rules, active response) + indexer (OpenSearch fork) + dashboard (OpenSearch Dashboards fork) + endpoint agent. GPLv2, all features free. |
| **S2: Elastic Security** (self-managed, free Basic licence) | Elasticsearch + Kibana + Fleet Server + Elastic Agent. Detection engine and prebuilt rules are free on Basic. ML anomaly detection and most action connectors need a paid tier. |
| **S3: OpenSearch + Security Analytics** | Apache-2.0 OpenSearch with the Security Analytics plugin: native Sigma detectors (2,200+ prepackaged rules, including a CloudTrail log type). No endpoint agent; needs Fluent Bit / Data Prepper / Logstash collectors. |

### 3.2 Scoring

| Criterion (weight) | **S1 Wazuh** | S2 Elastic Security | S3 OpenSearch + SA |
|---|---|---|---|
| Cost (25 %) | **5**: everything free | 4: core free; ML, response actions and most connectors (Slack/webhook from rules) are paid | 5: Apache 2.0 |
| Complexity (15 %) | **4**: one Docker Compose for a single node, ~3-4 GB RAM tuned | 2: ES + Kibana + Fleet Server + agents; ≥ 6-8 GB to be comfortable | 3: light cluster, but you assemble collectors + field mappings yourself |
| Security (10 %) | **4**: TLS between components by default, RBAC; default credentials must be rotated | 4: secure by default since 8.x | 4: security plugin, demo certificates must be replaced |
| Integration (20 %) | **5**: agent (FIM, SCA, vulnerability detection, log collection) + AWS/Azure/GCP modules + Docker/K8s logs + Suricata decoders + JSON decoder for Falco + integratord (webhook) + **active response (blocking)** | 5: very large integration catalogue, ECS, CloudTrail integration | 3: native Sigma is excellent, but no agent, no active response; enrichment and blocking must be built |
| Documentation (10 %) | 4: good official docs, very large student/lab community | **5**: excellent docs | 3: thinner security-specific docs |
| Academic value (20 %) | **5**: built-in MITRE ATT&CK view, compliance modules, a visible "detect → block" loop, cited first in the PFA | 4: polished UI, but the "wow" features (ML) are paid | 4: native Sigma is a strong detection-engineering story |
| **Weighted total** | **4.65** | **4.00** | **3.80** |

### 3.3 Decision

**Wazuh (S1).** It is the only option that covers collection (its own agent), detection, dashboards **and** blocking (active response) for free, within a RAM footprint this laptop can afford. Its indexer *is* OpenSearch, so OpenSearch query and dashboard skills carry over, and the report can discuss S3 as an architectural alternative.

**How Sigma fits.** Every rule is authored as a **Sigma** file (portable, reviewable, CI-validated). It is then implemented as a **Wazuh XML rule** with a test log. The Sigma-to-Wazuh conversion tooling is not mature, so translation is done by hand (or with a community backend if a Sprint 3 spike finds one usable). This is stated as a limitation, and pySigma can also emit OpenSearch queries to show portability.

---

## 4. Supporting components

Short comparisons; the full rationale is in the decision log.

| Layer | Chosen | Alternatives considered | Why |
|---|---|---|---|
| Kubernetes | ~~k3s via k3d~~ → **k3s single node in a Hyper-V VM** (DEC-013, Sprint 1) | kind, minikube, k3s in a Hyper-V VM | Smallest footprint; k3s is the distribution named in the PFA; API-server audit logging is configurable. **Spike S1:** Falco's modern eBPF probe on the WSL2 kernel. Fallback: k3s inside a Hyper-V VM. |
| VMs | **3 × Ubuntu Server 24.04 on Hyper-V** (+ on-demand attacker VM, DEC-013), created by ~~Vagrant~~ **Terraform (`terraform_data` + local PowerShell) + cloud-init** (DEC-014, DEC-015, Sprint 3), configured by **Ansible** | Terraform Hyper-V provider (community), Multipass, systemd containers | Hyper-V is already active (VirtualBox would conflict). Vagrant is the most reliable Hyper-V automation; Ansible satisfies the PFA's IaC wording. Fallback: systemd-enabled containers managed by Terraform. |
| IaC | **Terraform** (docker, kubernetes, helm, aws providers) + **Ansible** (run from WSL2) | Pulumi, Ansible-only | Both are named in the PFA. Terraform owns resources; Ansible owns host configuration. |
| Object storage + IAM-style keys | **MinIO** (pinned image built from source or the free Chainguard image) | SeaweedFS (S3 IAM identities, audit log), Garage (no bucket policies), Ceph RGW (too heavy) | MinIO has the closest S3 emulation for this project: users/access keys, policies, **anonymous/public bucket**, and a **JSON audit webhook** (API name, bucket, access key, source IP). That makes it the best local CloudTrail analogue. ⚠ The community edition has been in **maintenance mode since Dec 2025** with no official images. That is acceptable for an *internal-only deliberately vulnerable target* if documented. Fallback: SeaweedFS. |
| Database | **PostgreSQL** (container) | MySQL | Native log formats are well known; Wazuh has decoders. |
| Runtime security | **Falco** (Helm) | Tetragon, Tracee | Named in the PFA; default rules cover shell-in-container, crypto-mining and escape primitives; JSON output ingests easily. |
| Network IDS | **Suricata** (on vm-web / lab bridge) | Zeek (optional) | Native Wazuh decoders; ET Open rules include scans and mining pools. |
| Threat intelligence | **AbuseIPDB + AlienVault OTX** (free API keys) via Wazuh integration / CDB lists | MISP (optional, heavy) | Meets the TI requirement with near-zero RAM. |
| SOAR | **n8n** (self-hosted community edition) | Shuffle (needs its own OpenSearch, ~2 GB+), Python scripts | Named as an alternative in the PFA; ~0.4 GB; Wazuh integratord → n8n webhook. |
| Case management | **TheHive 5** (runs only in the `respond` profile) | DFIR-IRIS (lighter) | Named in the PFA. ⚠ Licence terms and RAM need checking in S5; DFIR-IRIS is the fallback. |
| Notifications | **Telegram bot** | Slack, e-mail | Free, simple bot API, mobile-friendly for a live demo. |
| CSPM | **Prowler** (Kubernetes provider; AWS provider on the AWS track) + **kube-bench** | ScoutSuite, Cloud Custodian | Prowler covers both tracks with one tool. |
| Attack simulation | **Stratus Red Team** (K8s techniques + AWS techniques on track O1), **Atomic Red Team** (Linux), **Hydra**, **Nmap**, a scripted miner simulator | Pacu, Caldera, Metasploit (optional) | Stratus gives reproducible, ATT&CK-labelled detonate/cleanup cycles, which suits purple teaming. |
| Git / CI | **GitHub private repo**, GitHub Actions (terraform fmt/validate, ansible-lint, sigma-cli check, gitleaks), pre-commit gitleaks | GitLab | Free; secret scanning; CI gives the DevSecOps evidence. |

---

## 5. Recommended stack (single coherent view)

| Layer | Technology |
|---|---|
| Lab host | Windows 11 + Hyper-V + WSL2 (Ubuntu) + Docker |
| Supervised infrastructure | 3 Hyper-V Ubuntu VMs (bastion, web, k3s node) + attacker VM · k3s · MinIO (S3 API + IAM-style keys) · PostgreSQL · internal networks + K8s NetworkPolicies |
| Optional real cloud | AWS account (Free plan only): IAM + CloudTrail + one S3 bucket, no compute · fallback: public CloudTrail dataset replay |
| IaC | Terraform (Hyper-V VMs + cloud-init, K8s, AWS) + Ansible, all in Git (DEC-014) |
| Collection | Wazuh agent · K8s API audit log · MinIO audit webhook · Falco · Suricata · app/DB logs · Wazuh aws-s3 module (optional track) |
| Storage / indexing | Wazuh indexer (OpenSearch-based) with an ISM retention policy |
| Detection | Wazuh rules (XML) authored from Sigma · correlation (frequency/sequence) · AbuseIPDB + OTX enrichment · ATT&CK Navigator coverage layer |
| Visualisation | Wazuh dashboard (SOC, ATT&CK, inventory/health) |
| Response | Wazuh active response (block IP) · n8n playbooks · TheHive cases · Telegram notifications · containment scripts (disable MinIO/IAM key, quarantine pod via NetworkPolicy, isolate VM) |
| Validation | Stratus Red Team · Atomic Red Team · Hydra · Nmap · miner simulator |
| CSPM | Prowler + kube-bench |
| DevSecOps | GitHub + Actions + pre-commit (gitleaks, terraform validate, ansible-lint, sigma check) |

**Expected cost: USD 0** (mandatory). The optional AWS track is limited to the no-charge Free plan or, with explicit approval, ≤ USD 1/month behind a budget alarm.

---

## 6. Candidate detection rules (feasibility check for the "≥ 15" requirement)

These show that ≥ 15 rules are reachable on the **local track alone**. **Superseded in Sprint 1** by the detection catalogue DET-01..21 / DET-A1..A6 in [log-source-matrix.csv](log-source-matrix.csv) and [architecture.md](architecture.md) §7.3.

| # | Detection | ATT&CK | Source | Track |
|---|---|---|---|---|
| 1 | SSH brute force | T1110.001 | Wazuh agent (auth.log) | Local |
| 2 | Successful login after a brute-force burst (correlation) | T1078 | Wazuh agent | Local |
| 3 | New local user / addition to sudo group | T1136.001, T1098 | Wazuh agent / auditd | Local |
| 4 | `authorized_keys` or sudoers modified (FIM) | T1098.004 | Wazuh FIM | Local |
| 5 | `kubectl exec` into a pod | T1609 | K8s audit | Local |
| 6 | Privileged pod / hostPath mount created | T1610, T1611 | K8s audit | Local |
| 7 | ClusterRoleBinding to cluster-admin | T1098.006 | K8s audit | Local |
| 8 | Secrets listed/read by a ServiceAccount | T1552.007 | K8s audit | Local |
| 9 | Shell spawned in a container | T1059.004 | Falco | Local |
| 10 | Crypto-miner behaviour (process + pool DNS) | T1496 | Falco + Suricata | Local |
| 11 | Container escape primitive (nsenter / host mount) | T1611 | Falco | Local |
| 12 | Bucket set to anonymous/public | T1530 | MinIO audit | Local |
| 13 | Mass object download (exfiltration volume) | T1530 | MinIO audit (frequency) | Local |
| 14 | Access key used from a new source IP | T1078.004 | MinIO audit | Local |
| 15 | New access key / service account created | T1098.001, T1136.003 | MinIO audit / K8s audit | Local |
| 16 | Audit logging disabled / agent stopped | T1562.008, T1562.001 | MinIO/K8s config, Wazuh | Local |
| 17 | Network scan | T1046 | Suricata | Local |
| 18 | Connection from a known-malicious IP | T1071 + TI | AbuseIPDB/OTX | Local |
| A1 | `StopLogging` / `DeleteTrail` | T1562.008 | CloudTrail | AWS |
| A2 | `CreateUser` / `CreateAccessKey` for another user | T1136.003, T1098.001 | CloudTrail | AWS |
| A3 | Admin policy attached | T1098.003 | CloudTrail | AWS |
| A4 | Public bucket policy (`PutBucketPolicy`) | T1530 | CloudTrail | AWS |
| A5 | Burst of `AccessDenied` on List/Get (enumeration) | T1087.004, T1580 | CloudTrail | AWS |
| A6 | Bulk SSM SecureString retrieval | T1555.006 | CloudTrail | AWS |

All 6 PFA Phase 3 techniques are covered: Valid Accounts (2, 14), Create Cloud Account (15, A2), Unsecured Credentials (8, A6), Data from Cloud Storage (12, 13, A4), Resource Hijacking (10), Impair Defenses (16, A1).

---

## 7. Fact check and open verifications

| Fact used | Status | Source |
|---|---|---|
| AWS: new accounts get up to $200 in credits; Free plan lasts 6 months or until credits run out; ineligible if you have ever had an AWS account | Verified (AWS pages) | [AWS Free Tier FAQs](https://aws.amazon.com/free/faqs/), [AWS News Blog](https://aws.amazon.com/blogs/aws/aws-free-tier-update-new-customers-can-get-started-and-explore-aws-with-up-to-200-in-credits/) |
| AWS: "no credit card required" sign-up for most new customers (Sept 2026) | **Unverified**: AWS pages give conflicting dates | [AWS What's New (2026-09)](https://aws.amazon.com/about-aws/whats-new/2026/09/New-AWS-Builder-Experience) |
| CloudTrail: event history free; first trail copy of management events free (S3 storage/requests extra) | From prior knowledge, **verify on the pricing page in S1** | aws.amazon.com/cloudtrail/pricing |
| AWS Academy Learner Lab restricted to us-east-1/us-west-2; IAM restrictions | Partially verified; IAM restriction details not confirmed | [Learner Lab doc (example school)](https://cyberlab.pacific.edu/courses/comp175/resources/aws-academy/AWS_Academy_Learner_Lab-Foundational_Services.pdf) |
| Azure for Students: $100, 12 months, no card, academic e-mail, supply-limited, subscription disabled when exhausted | Verified | [Azure for Students offer](https://azure.microsoft.com/en-us/pricing/offers/students/), [FAQ](https://azure.microsoft.com/en-us/free/free-account-students-faq/) |
| Wazuh current stable 4.14.x; 5.0 in beta; all-in-one minimum ≈ 4 vCPU / 8 GB (production) | **Conflicting secondary sources**; pin the version from the official release notes in S1 | [Wazuh mailing list](https://groups.google.com/g/wazuh/c/lP-OWauFH78) |
| Elastic Basic: free SIEM + detection engine + prebuilt rules; ML anomaly detection paid | Verified at the high level; exact tier per feature on the official matrix | [Elastic subscriptions](https://www.elastic.co/subscriptions) |
| OpenSearch Security Analytics: 2,200+ Sigma rules, CloudTrail log type | Verified | [AWS docs](https://docs.aws.amazon.com/opensearch-service/latest/developerguide/security-analytics.html), [OpenSearch blog](https://opensearch.org/blog/how-to-create-custom-threat-detection-rules/) |
| LocalStack Community discontinued 2026-03-23; free Hobby tier needs an account, non-commercial | Verified, which is why LocalStack is **not** used as an AWS emulator | [LocalStack blog](https://blog.localstack.cloud/the-road-ahead-for-localstack/), [InfoQ](https://www.infoq.com/news/2026/02/localstack-aws-community) |
| MinIO Community: no official images since Oct 2025, maintenance mode since Dec 2025 | Verified | [InfoQ](https://infoq.com/news/2025/12/minio-s3-api-alternatives/), [Docker blog](https://www.docker.com/blog/minio-end-of-life-how-to-stay-patched-and-audit-ready-with-docker-els/) |
| TheHive 5 community licence terms and limits | **Unverified**: check in S5 | strangebee.com |
| Falco modern-eBPF probe on the WSL2 kernel | **Unverified**: spike in S1 | falco.org docs |

## 8. Spikes required before committing (Sprint 1, time-boxed)

| Spike | Question | Time box | Fallback if it fails |
|---|---|---|---|
| ~~SP-1~~ | ~~Does Falco run on k3d nodes under the WSL2 kernel?~~ Closed by DEC-013 | — | — |
| SP-2 | Can Vagrant Hyper-V VMs reach the Wazuh manager in WSL2 (mirrored networking) and be reached by Ansible? | 0.5 day | Wazuh in a Hyper-V VM, or systemd containers instead of VMs |
| SP-3 | Does the MinIO audit webhook give enough fields (API, bucket, key, source IP, status) for rules 12-16? | 0.5 day | SeaweedFS |
| SP-4 | Real RAM per profile (architecture §9)? | 0.5 day | Fewer nodes, smaller heaps, or move the SIEM to a 2nd machine |
