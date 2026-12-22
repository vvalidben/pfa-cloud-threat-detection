# Decision Log

> Lightweight ADR format. Statuses: **Proposed** → **Accepted** (student) → **Validated** (supervisor) · or **Rejected** / **Superseded by DEC-xxx**.
> Every decision links back to requirements in [requirements-traceability.csv](requirements-traceability.csv) and to the scoring in [technology-decision-matrix.md](technology-decision-matrix.md).

| ID | Title | Status | Date |
|----|-------|--------|------|
| DEC-000 | Sprint 0 working rules (no provisioning before approval, $0 budget) | Accepted (student instruction) | 2026-12-15 |
| DEC-001 | Lab platform: hybrid local-first + optional AWS control-plane track (AWS deferred to S2-S3) | **Accepted** (student); supervisor validation pending | 2026-12-15 |
| DEC-002 | SIEM/XDR: Wazuh single node | **Accepted** (student) | 2026-12-15 |
| DEC-003 | Kubernetes: k3s via k3d | **Superseded by DEC-013** | 2026-12-15 |
| DEC-004 | IaC: Terraform + Ansible (+ Vagrant for Hyper-V VMs) | **Accepted**; VM part **amended by DEC-014** | 2026-12-15 |
| DEC-005 | Object storage and IAM emulation: MinIO (fallback SeaweedFS) | **Accepted** (student), subject to spike SP-3 | 2026-12-15 |
| DEC-006 | Detection-as-code: Sigma source + Wazuh XML implementation | **Accepted** (student) | 2026-12-15 |
| DEC-007 | Response: n8n + TheHive + Telegram + Wazuh active response | **Accepted** (student) | 2026-12-15 |
| DEC-008 | Threat intelligence: AbuseIPDB + OTX (MISP optional) | **Accepted** (student) | 2026-12-15 |
| DEC-009 | Additional sensors: Falco + Suricata | **Accepted** (student), subject to spike SP-1 | 2026-12-15 |
| DEC-010 | Repository and DevSecOps: GitHub private + Actions + gitleaks | **Accepted** (student) | 2026-12-15 |
| DEC-011 | Attack tooling and rules of engagement | **Accepted** (student) | 2026-12-15 |
| DEC-012 | Second machine policy: the project must run on the student's laptop alone | **Accepted** (student) | 2026-12-15 |
| DEC-013 | Untrusted lab entirely on Hyper-V (k3s in its own VM, attacker VM); Docker Desktop hosts only the trusted platform | **Accepted** (student); supervisor validation pending | 2026-12-15 |

| DEC-014 | Hyper-V VMs created by Terraform (`taliesins/hyperv`) with cloud-init instead of Vagrant | **Accepted** (student, 2026-12-15); supervisor validation pending | 2026-12-15 |
| DEC-015 | Hyper-V VMs driven by local PowerShell from Terraform (no provider, no WinRM) | **Accepted** (student) | 2026-12-16 |
| DEC-016 | SIEM on Docker Desktop with WSL mirrored networking: agent ports through a scoped WSL Hyper-V firewall rule; Compose under `config/siem/`; ingestion rules instead of archives for verification | **Accepted** (student approved the apply) | 2026-12-16 |
| DEC-017 | Workload images and app scope: Chainguard MinIO (upstream images discontinued), stdlib shop-api (orders as MinIO invoices), workload rules activated only after logtest | **Accepted** (student approved the applies; deployed and verified 2026-12-20) | 2026-12-17 |
| DEC-019 | Response: lightweight custom SOAR (`pfa-soar`, stdlib Python) instead of n8n + TheHive/Cortex or Shuffle; approval-gated containment only | **Accepted** (Sprint 11 brief); 3 playbooks verified live 2026-12-22 | 2026-12-22 |
| DEC-018 | Threat intelligence: AbuseIPDB as the one integrated provider (Wazuh custom integration, cached, quota-aware); OTX deferred to offline CDB lists, MISP optional; no automatic block on a reputation | **Accepted** (Sprint 9 brief); verified live with a free key 2026-12-21 | 2026-12-21 |

> All decisions were accepted by the student on 2026-12-15 ("do as you suggest"). They become **Validated** once the supervisor approves them at the G0 weekly meeting.

---

## DEC-000: Sprint 0 working rules
- **Context:** Student instructions for Sprint 0.
- **Decision:** (1) No infrastructure provisioning, cloud sign-up or purchase before explicit approval. (2) Free cloud credits are not assumed, so the mandatory scope must be reachable at USD 0. (3) Recommendations are presented for approval before implementation.
- **Traces:** CON-07, CON-08.

## DEC-001: Lab platform
- **Context:** The PFA asks for a justified choice among AWS (Free Tier / Academy), Azure for Students and a local private cloud (OpenStack/Proxmox) (PLT-01). Constraints: $0 without assuming credits; one laptop with 16 GB RAM (CON-07, CON-09).
- **Options:** P1 AWS · P2 Azure for Students · P3 OpenStack · P4 Proxmox · P5 Hybrid local-first (see matrix §2).
- **Decision (proposed): P5.** The mandatory lab runs locally (Hyper-V VMs + k3s + S3-compatible store + PostgreSQL). An **optional AWS control-plane track** (IAM + CloudTrail + one S3 bucket, **no compute**) is enabled only if the student is eligible for the AWS Free plan (or explicitly accepts ≤ USD 1/month behind a budget alarm). Fallback for real cloud logs: replay of public CloudTrail datasets.
- **Rationale:** P5 is the only option that passes both knock-outs; weighted score 4.10 vs AWS 3.90. P3/P4 fail the hardware knock-out; P1/P2 fail the $0 knock-out as a *foundation*. AWS rather than Azure for the optional track because the PFA's attack tools and techniques are AWS-centric.
- **Consequences:** (+) zero cost, full control, reproducible offline, safe. (−) The control-plane telemetry is *emulated* (K8s audit, MinIO audit) unless O1/O2 are used; geo-based detections need injected events; this must be acknowledged as a limitation in the report. Supervisor acceptance is needed (R17).
- **Amendment (2026-12-15, accepted):** The AWS track is **deferred**. It is considered only once the local lab has passed G1 (rebuild from code) and G2 (all local sources ingesting), i.e. Sprint 2-3 at the earliest. Activation requires the student's explicit "go" at that time. Conditions: Free plan only, no compute, budget alarm at USD 1, `terraform destroy` after each session. The mandatory scope never depends on it.
- **Revisit if:** the school or supervisor provides AWS Academy / credits → promote the AWS track to mandatory; or a second machine becomes available → reconsider Proxmox.
- **Traces:** PLT-01, PH0-02, OBJ-03, ARC-01, ARC-02b, CON-07, CON-09.

## DEC-002: SIEM/XDR: Wazuh single node
- **Options:** Wazuh · Elastic Security (Basic) · OpenSearch + Security Analytics (matrix §3).
- **Decision (proposed): Wazuh** (4.14.x; exact version pinned in S1 from the official release notes) as a single-node Docker deployment (manager + indexer + dashboard).
- **Rationale:** Score 4.65 vs 4.00 vs 3.80. All features are free (agent, FIM, SCA, vulnerability detection, cloud modules, active response); it fits the RAM budget; it has a built-in MITRE view; it is cited first in the PFA. The indexer is OpenSearch-based, so the OpenSearch ecosystem stays available.
- **Consequences:** (+) one product covers layers 2-5 partly. (−) Wazuh rule language is less expressive than EQL/Sigma-native engines; correlation is limited to frequency/`if_matched_sid` patterns; no built-in ML.
- **Revisit if:** the RAM spike (SP-4) fails badly → consider OpenSearch + Fluent Bit, which is lighter but more integration work.
- **Traces:** ARC-02a, ARC-03, ARC-04a, ARC-05a, DEL-04.

## DEC-003: Kubernetes: k3s via k3d (SUPERSEDED by DEC-013)
- **Decision (proposed):** k3s via k3d in Docker/WSL2 (1 server + 1 agent), API-server audit policy enabled.
- **Rationale:** Lightest option; k3s is named in the PFA; audit logs are a core "cloud control-plane" source.
- **Risk / fallback:** Falco driver on the WSL2 kernel (SP-1) → fallback: k3s inside a Hyper-V Ubuntu VM.
- **Traces:** ARC-01, PH1-01, PH2-06.

## DEC-004: Infrastructure as Code
- **Decision (proposed):** Terraform for resources (docker, kubernetes, helm, aws providers); Ansible from WSL2 for host configuration and agent deployment; Vagrant (hyperv provider) only to create the 2 Hyper-V VMs.
- **Rationale:** Terraform and Ansible are required by DEL-03. Hyper-V is already active (VirtualBox would conflict), and Vagrant is the most reliable Hyper-V automation available. *Correction 2026-12-15: only the hypervisor platform used by WSL2 is active; the Hyper-V role itself must still be enabled (risk register B6). The choice of Hyper-V is unchanged.*
- **Consequences:** Three tools to learn, but with a clean separation of roles. State files are local and git-ignored (no remote state needed for a single-person lab; for a team, Terraform Cloud's free tier or a shared backend can be decided in S1).
- **Fallback:** If SP-2 fails, "VMs" become systemd containers managed by Terraform (loses the VM-isolation demonstration).
- **Traces:** DEL-03, PH1-05, CON-02.

## DEC-005: Object storage and IAM emulation
- **Decision (proposed):** MinIO as the S3-compatible store, with users/access keys/policies and the **audit webhook** feeding Wazuh. Use a pinned, self-built image or the free Chainguard image.
- **Rationale:** MinIO's audit events are the closest local equivalent of CloudTrail data and management events for S3/IAM. They enable rules 12-16 and the "access-key theft" and "bucket exfiltration" scenarios.
- **Known issue:** MinIO Community has been in **maintenance mode since Dec 2025** with no official images. It is acceptable as an **internal-only, deliberately vulnerable target**; the report will state this explicitly (it is even a good supply-chain discussion point).
- **Fallback:** SeaweedFS (S3 identities + audit log) if SP-3 shows missing fields or image problems.
- **Traces:** ARC-01, ARC-02b, PH1-01, PH4-03.

## DEC-006: Detection-as-code format
- **Decision (proposed):** Each detection lives in `detections/<id>/` with a **Sigma** rule (canonical, documented, CI-validated), the **Wazuh XML** implementation, positive/negative **test logs**, the **attack procedure** that triggers it, ATT&CK mapping and FP notes.
- **Rationale:** Meets DEL-05 ("documentées, mappées ATT&CK") and PH3-02 (Sigma), and gives a reviewable, testable library.
- **Consequences:** Sigma → Wazuh translation is mostly manual (R09). pySigma → OpenSearch queries can show portability.
- **Traces:** ARC-04a, DEL-05, PH3-01, PH3-02, PH3-07.

## DEC-007: Response stack
- **Decision (proposed):** Wazuh integratord → **n8n** webhook (SOAR) → **TheHive 5** case + **Telegram** notification + containment actions (MinIO/IAM key disable, K8s pod quarantine, Wazuh active response IP block). TheHive runs only in the `respond` Compose profile.
- **Options rejected:** Shuffle: its own OpenSearch backend costs ~2 GB+ RAM. Cortex: optional only.
- **Fallback:** DFIR-IRIS if TheHive's licence or RAM is a problem (to be checked in S5).
- **Traces:** OBJ-06, ARC-05b-d, DEL-07, PH5-01..06.

## DEC-008: Threat intelligence
- **Decision (proposed):** AbuseIPDB + AlienVault OTX (free API keys) with result caching; a local CDB list for offline demos. MISP stays optional (RAM).
- **Traces:** ARC-04c, OPT-01.

## DEC-009: Additional sensors
- **Decision (proposed):** Falco (Helm, JSON output → Wazuh) for container runtime; Suricata (ET Open) on the lab segment for network IDS. Zeek optional.
- **Rationale:** Required for the cryptominer, container-escape and scan scenarios (PH4-03).
- **Traces:** PH2-06, PH2-07.

## DEC-010: Repository and DevSecOps
- **Decision (proposed):** Private GitHub repository; branch protection on `main`; pre-commit hooks (gitleaks, terraform fmt, yamllint); GitHub Actions (terraform validate, ansible-lint, sigma check, gitleaks); `.env`, `*.tfstate`, `*.tfvars` git-ignored; secrets kept locally (`.env` / OS keychain).
- **Traces:** PH0-03, CON-02, CON-04.

## DEC-011: Attack tooling and rules of engagement
- **Decision (proposed):** Stratus Red Team (K8s; AWS techniques that create no compute on the optional track), Atomic Red Team (Linux), Hydra, Nmap, and a miner **simulator**. All tooling runs inside VMs/WSL; every script enforces a target allow-list; no external targets.
- **Traces:** PH4-01..05, OBJ-05.

## DEC-013: Untrusted lab entirely on Hyper-V
- **Context:** Sprint 1 architecture design ([architecture.md](architecture.md) §1). With k3d, the vulnerable cluster ran as privileged containers in the same Docker Desktop VM as Wazuh and n8n. Container traffic to Hyper-V VMs is also NAT'd behind the host IP.
- **Problems found:** (1) a container escape (a PFA scenario) would reach the SIEM; (2) attack source IPs would appear as 10.10.10.1, and active response would block the host and cut off its own agents; (3) the Falco driver on the WSL2 kernel was uncertain (SP-1).
- **Decision (accepted by the student 2026-12-15):** k3s runs as a single node in its own Hyper-V VM `vm-k3s`, with MinIO and PostgreSQL as workloads. Attacks come from an on-demand Hyper-V VM `vm-attacker` with its own IP. Docker Desktop runs only Wazuh, n8n and TheHive.
- **Consequences:** (+) real hypervisor boundary between untrusted and trusted zones; correct source IPs; standard kernel for Falco; the host agent reads the K8s audit log outside Kubernetes (better resistance to logging manipulation). (−) One more VM to build (Vagrant/Ansible); the full E2E demo needs ~15.9 GB (architecture §9), so the two-machine variant or stopping vm-web is needed for that demo.
- **Supersedes:** DEC-003. **Amends:** DEC-005 (MinIO now a StatefulSet in k3s), DEC-004 (Terraform manages K8s/MinIO objects; Vagrant creates 4 VMs).
- **Traces:** ARC-01, PH1-01, CON-09, R01, R07, R15.

## DEC-014: Hyper-V VMs created by Terraform with cloud-init (amends DEC-004)
- **Context:** Sprint 3 requires Terraform for the infrastructure, including the VMs. DEC-004 had planned Vagrant for the Hyper-V VMs.
- **Decision (accepted by the student 2026-12-15):** the community provider `taliesins/hyperv` 1.2.1 creates the switch, differencing disks, cloud-init seed ISOs and Gen 2 VMs. cloud-init (NoCloud) applies a secure baseline (key-only `ops`, sshd hardening, ufw default-deny). The Hyper-V API is reached over WinRM on **127.0.0.1 only** as a dedicated non-admin user in *Hyper-V Administrators* (`infra/host/Enable-LocalWinRM.ps1`). Host IP, NAT and firewall are applied by `Set-LabHostNetwork.ps1` through `terraform_data`.
- **Rationale:** a single IaC tool and state for the whole infrastructure layer (plan/apply/destroy, like a real cloud); cloud-init avoids Vagrant's shared default credentials; security groups become reviewable Terraform data; port mirroring for Suricata comes for free.
- **Consequences:** (+) `terraform plan` shows every VM, rule and IP before anything exists. (−) Community provider, last released 2024-02 and self-signed (R24); WinRM becomes a (loopback-only) management interface (TP-16, SC-17); `envs/lab` apply needs an elevated terminal.
- **Fallback:** if spike SP-6 fails, Vagrant (original DEC-004) or PowerShell `New-VM` scripts, keeping the same cloud-init seed.
- **Traces:** DEL-03, PH1-01, PH1-05, CON-09, R23, R24.
- **Status:** superseded in part by DEC-015 (no Hyper-V provider, no WinRM).

## DEC-015: Hyper-V VMs created by local PowerShell from Terraform (supersedes the provider part of DEC-014)
- **Context:** Spike SP-6 failed. Over the WinRM loopback, the non-admin `pfa-hyperv` user (a member of *Hyper-V Administrators*) was denied the Hyper-V cmdlets ("Command has already been closed"). The Go WinRM client also cannot do NTLM message encryption over HTTP. Keeping the provider would have needed an administrator account exposed over WinRM.
- **Decision (accepted by the student 2026-12-16, "Local PowerShell"):** Terraform keeps the plan, state and lifecycle. Each Hyper-V object is a `terraform_data` resource with a `local-exec` that runs `infra/host/Set-LabVm.ps1` or `Set-LabHostNetwork.ps1` in the elevated terminal running `terraform apply`. The cloud-init NoCloud seed is now a FAT32 `CIDATA` VHDX instead of an ISO. The only provider in `envs/lab` is `hashicorp/local`. `Bootstrap-Lab.ps1` removes the WinRM listener, its certificate, the `pfa-hyperv` user and its ACE; `Enable-LocalWinRM.ps1` is deleted.
- **Rationale:** no remote management interface at all (closes TP-16), no community or self-signed provider (closes R24), and the plan, state and destroy semantics are unchanged.
- **Consequences:** (+) applied successfully on 2026-12-16: 22 resources, with bastion, web and k3s running and the attacker VM off. (−) Drift is not detected inside Hyper-V objects, only through the trigger inputs. Applies need an elevated terminal (UAC), as before.
- **Traces:** DEL-03, PH1-01, PH1-05, CON-09, R23, R24, TP-16, SC-17.

## DEC-016: SIEM network path, layout and verification method (Sprint 5)
- **Context:** Wazuh runs on Docker Desktop (DEC-002, DEC-013). WSL uses `networkingMode=mirrored`, so that Ansible can reach the lab (Sprint 4). In that mode the listener for `-p 10.10.10.1:1514` lives inside the WSL VM, whose Hyper-V firewall blocks inbound traffic by default. The first agent connectivity test failed, which risk R07 / blocker B2 had anticipated.
- **Decision:**
  1. **Network path.** Allow exactly flow F1 through the WSL VM's Hyper-V firewall: TCP 1514/1515 from .10/.20/.30 only. It is one rule, created and removed by `Set-LabHostNetwork.ps1` through Terraform (`wsl_mirrored_platform`), next to the existing Windows rule. Applied with the student's approval on 2026-12-16 (1 replaced, VMs untouched).
  2. **Layout.** The Compose file lives in `config/siem/` with the manager, indexer and dashboard config (the Sprint 5 brief), not in `infra/docker/`. Agent group configs live in `config/agents/`.
  3. **Verification method.** The verifier proves ingestion with **ingestion rules**: level-3 rules that match only its own benign events, plus per-source groups. Archives (`logall_json`) stay off as designed (§6.2), which keeps the disk and indexer load low.
- **Rationale:** it keeps the one-laptop design (no Wazuh VM, saves about 1 GB of RAM) and keeps the firewall scope at "3 IPs × 2 ports" in both layers. The new rule is versioned and appears in `terraform plan`.
- **Consequences:**
  - (+) Agents connect; nothing else is reachable from the lab (tested).
  - (−) The platform depends on WSL mirrored mode and Docker Desktop. Fallback SP-2: Wazuh in a VM.
- **Traces:** ARC-02a, ARC-03, PH2-01, R07, B2, SC-32, F1.

## DEC-019: Incident-response platform (Sprint 11, 2026-12-22)
- **Decision:** a lightweight custom SOAR in the SIEM Compose stack (128 MB, own least-privilege identities, hash-chained audit, one-time approval tokens). Case fields follow TheHive's model for a later migration.
- **Rationale:** TheHive + Cortex (~3 GB with Cassandra and Elasticsearch) and Shuffle (several containers and its own OpenSearch) do not fit the 16 GB host; every safety rule stays in reviewable, tested code. Comparison: [incident-response-process.md](incident-response-process.md) section 1.
- **Changes DEC-007:** no n8n, no TheHive, no Telegram (Mailpit e-mail); containment never runs without explicit approval (no automatic containment tier).
- **Traces:** OBJ-06, DEL-07, PH5-01..06.

## DEC-018: Threat-intelligence provider (Sprint 9, 2026-12-21)
- **Decision:** integrate **AbuseIPDB** (IP reputation with a 0-100 abuse-confidence score) as a Wazuh custom integration for the public IPs of alerts of level >= 7; results cached 24 h, daily budget, `Retry-After` honoured. OTX later as offline CDB lists; MISP stays optional (RAM).
- **Rationale:** the only candidate that returns a per-IP reputation **with** a confidence; no infrastructure (MISP needs several GB of RAM the laptop lacks); explicit quota headers. Comparison: [threat-intelligence.md](threat-intelligence.md) §1.
- **Changes DEC-008:** one provider instead of two; DET-18 no longer drives `firewall-drop`: an external score alone never blocks (Sprint 9 requirement).
- **Traces:** ARC-04c, BF-14, M9.

## DEC-017: Workload images and application scope (prepared 2026-12-17)
- **Context:** The workloads (C-13..C-18) were prepared while the lab could not run (laptop memory). Upstream MinIO stopped publishing community images in October 2025 and archived the repository in April 2026, and a known CVE stays unpatched there.
- **Decision:**
  1. **MinIO image.** Use the free Chainguard image `cgr.dev/chainguard/minio` (+ `minio-client`), pinned by digest. This is the fallback DEC-005 already named. Chainguard's free tier only serves `:latest`, so the digest is the version pin.
  2. **Distroless bootstrap.** The images have no shell, so the MinIO bootstrap job runs one `mc` command per init container, using `MC_HOST_lab`.
  3. **shop-api.** It uses only the Python standard library (no `pip` in run mode). Orders are stored as invoices in MinIO through SigV4 with a least-privilege `shop-api` key. PostgreSQL holds the synthetic customers and is the V-07 / DB-log target. The app does not talk to PostgreSQL yet: adding a driver needs a built image (deferred).
  4. **Workload rules.** `pfa_workload_rules.xml` is kept **unmounted** until each rule is tested with `wazuh-logtest` on real lines. A broken rules file would stop analysisd.
- **Consequences:**
  - (+) Every image is pinned by digest, every chart by version, and nothing is downloaded in run mode.
  - (−) The Chainguard `latest` digest moves: re-pinning is a deliberate change. The shop's database integration is simplified.
- **Traces:** C-13..C-18, DEC-005, LS-04, LS-07, LS-09..11, R19.

## DEC-012: Second machine policy
- **Context:** The student is in a binôme and a friend's machine may be available (A6, R21).
- **Decision:** Every component must run on the student's laptop alone, using the Compose profiles. The second machine is an accelerator, never a dependency.
  - If it belongs to the **binôme partner**, it hosts the SIEM + response stack and the laptop hosts the lab + attacks (roadmap §6).
  - If it belongs to **someone outside the project**, it is used only for heavy tests, never for the defence, and no secrets are left on it.
- **Traces:** CON-09, R01, R21.

---

## Pending questions (Sprint 0 closure)

Answers received 2026-12-15:

1. **Approval of DEC-001 to DEC-012:** ✅ accepted by the student 2026-12-15; ⏳ supervisor validation at the next weekly meeting
2. **Team:** ✅ binôme. **Defence date:** ❓ still unknown
3. **AWS:** ✅ student believes they never had an account, so probably Free-plan eligible. Whether to use the optional AWS track at all: ⏳ part of the approval
4. **Second machine:** ✅ a friend's machine may be available. ❓ Is it the binôme partner's? Specs (RAM/CPU/disk)? Available on demo day? (R21)
5. **Language:** ✅ English working docs, French report and cahier des charges
