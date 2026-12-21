# Risk Register

> **Status**: v0.1 (Sprint 0), 2026-12-15. Reviewed at every sprint review and at each gate.
> **Scale**: Probability (P) and Impact (I) from 1 (very low) to 5 (very high). **Score = P × I**. 🔴 ≥ 15 · 🟠 8-14 · 🟢 ≤ 7.
> **Owner**: "Student" until the team is known (assumption A2).

## 1. Risk register

| ID | Risk | Cat. | P | I | Score | Early warning sign | Mitigation (preventive) | Contingency (if it happens) | Status |
|----|------|------|---|---|-------|-------------------|------------------------|-----------------------------|--------|
| R01 | **Laptop RAM (16 GB) cannot run the full stack at once** | Capacity | 4 | 4 | 🔴 16 | Swapping, indexer OOM, dashboard timeouts | Compose profiles (`detect`, `respond`); WSL2 memory cap in `.wslconfig`; indexer heap 1 GB; Hyper-V dynamic memory; single-node k3s VM; spike SP-4 (see architecture §9) | Move the SIEM to a teammate's machine; replace TheHive with DFIR-IRIS; run the demo in two segments | Open |
| R02 | **Unexpected cloud bill** | Cost | 2 | 5 | 🟠 10 | Any non-zero line on the billing page | Mandatory scope is local; AWS track only on the Free plan; **no compute resources**; budget alarm at USD 1; `terraform destroy` + Stratus `cleanup` after every session; tag every resource | Delete the resources immediately; open an AWS support case (first-time-mistake waivers are common but **not guaranteed**) | Open |
| R03 | **No eligible AWS account → no real CloudTrail** | Scope | 3 | 3 | 🟠 9 | Sign-up refused, or an account already existed | Optional by design (O1) | Replay public CloudTrail datasets (O2); Azure for Students (O7) | Open |
| R04 | **Secrets committed to Git** (cloud keys, API tokens, Telegram bot token) | Security | 2 | 5 | 🟠 10 | gitleaks finding, GitHub secret-scanning alert | `.gitignore` for `.env`/`*.tfstate`/`*.tfvars`; gitleaks pre-commit + CI; short-lived AWS credentials (SSO / `aws sts`), never root keys; private repo | Revoke and rotate immediately; rewrite history; record an incident (also good report material) | Open |
| R05 | **Attack traffic reaches a third party** (legal/ethical breach) | Legal | 1 | 5 | 🟢 5 (managed as 🔴) | Any destination outside the lab CIDRs in Suricata/firewall logs | Rules of engagement; target allow-list in every script; internal-only Hyper-V switch; egress blocked from vulnerable workloads; Stratus only against our own account | Stop all tests, document, inform the supervisor | Open |
| R06 | **Real malware/miner on the personal laptop** | Security | 2 | 4 | 🟠 8 | Defender alerts on the host, sustained CPU | Miner *simulator* (no mining binary); attack tools run only inside VMs/WSL; snapshot VMs before tests; never disable Defender globally | Restore from snapshot / rebuild from IaC; full Defender scan | Open |
| R07 | **Windows networking complexity** (Hyper-V internal switch ↔ Docker Desktop published ports) breaks agent ↔ manager or n8n ↔ lab connectivity | Technical | 4 | 3 | 🟠 12 | Agents "never connected", changing VM IPs | Static IPs on a dedicated internal switch (not Default Switch); agents connect **out** to 10.10.10.1; attacker on its own VM so source IPs are real (DEC-013); spike SP-2 (revised) | Run the Wazuh manager inside a small Hyper-V VM on the same switch | **Mitigated 2026-12-16**: the agents could not connect at first (WSL Hyper-V firewall, mirrored mode); fixed by a scoped rule via Terraform (DEC-016); 3 agents active, ingestion verified |
| R08 | **Licence/distribution changes** in third-party tools (MinIO maintenance mode, LocalStack, TheHive, Elastic) | Supply chain | 3 | 3 | 🟠 9 | Image no longer pullable, licence prompt | Pin image digests; mirror the images we use; identify a fallback per component (decision matrix §4) | Switch to the fallback: SeaweedFS, DFIR-IRIS, etc. | Open |
| R09 | **No mature Sigma → Wazuh converter** | Technical | 3 | 2 | 🟢 6 | Spike in S3 finds no usable backend | Treat Sigma as the documented source; translate by hand with a test log per rule | Keep the Sigma files + pySigma OpenSearch queries as a portability demonstration | Open |
| R10 | **Scope creep** (the PFA lists ~30 tools) | Planning | 4 | 4 | 🔴 16 | Sprint goals missed while "optional" tools are being installed | MUST/SHOULD/COULD split ([project-scope.md](project-scope.md) §5); optional items only after the gate they depend on is green; WIP limit of 1 optional item at a time | Drop COULD items; protect DEL-05/06/07 | Open |
| R11 | **Schedule slip** (exams, holidays, other courses; defence date unknown) | Planning | 3 | 4 | 🟠 12 | Burn-down below plan for 2 consecutive weeks | 2-week sprints with gates; 1-week buffer before S7; document continuously | Re-plan with the supervisor; cut SHOULD items in the order: Prometheus → Zeek → CSPM → behavioural extras | Open |
| R12 | **Live demo fails on defence day** | Delivery | 3 | 5 | 🔴 15 | Flaky rebuild, slow cold start | Backup video (PFA requirement) recorded ≥ 1 week before; scripted demo runbook; warm start (stack up 30 min early); VM snapshots; offline-capable (no dependency on external APIs during the demo) | Switch to the video and show artefacts (dashboards, cases) from a pre-recorded run | Open |
| R13 | **High false-positive rate** spoils the metrics | Quality | 3 | 3 | 🟠 9 | Noisy alerts in the 24h benign baseline | Benign baseline before tuning; whitelist lab automation identities; threshold tuning; FP notes per rule | Report FPs honestly with a tuning plan; this is a strength in a detection-engineering report | Open |
| R14 | **Disk exhaustion** (~94 GB free) from indices, images, VM disks | Capacity | 3 | 3 | 🟠 9 | < 25 GB free | ISM retention of 7 days for alerts and 3 days for archives; `docker system prune` routine; dynamically expanding VHDX with 20 GB max | Delete old indices; move VM disks / WSL vhdx to another drive | Open |
| R15 | **Falco cannot load a driver on the WSL2 kernel** | Technical | 3 | 3 | 🟠 9 | Falco pod CrashLoop / "no driver" | ~~Spike SP-1~~: k3s now runs in a Hyper-V VM with a standard Ubuntu kernel (DEC-013) | — | **Closed** (2026-12-15) |
| R16 | **Team / bus factor**: binôme (confirmed); each partner may know only "their" half | Organisation | 2 | 3 | 🟢 6 | One partner cannot explain the other's component | Role split with shared ownership of detections (roadmap §6); pull-request review by the partner; everything in Git + docs | Pair-programming sessions before the defence | Open |
| R23 | **Host-level changes for the lab** (Hyper-V switch, firewall/NAT, VMs via elevated `local-exec`; mirrored WSL networking) weaken the student's laptop if misconfigured | Security | 2 | 3 | 🟡 6 | stale firewall rules or NAT after a session | No remote management channel (WinRM removed, DEC-015); NAT only in build mode; idempotent scripts with destroy paths; verification commands in cloud-cost-and-teardown.md | `terraform destroy` (approved) or remove the 'PFA Lab' firewall group, `pfa-lab-nat` and `.wslconfig` | Open (reduced 2026-12-16) |
| R24 | **Community Hyper-V provider** (`taliesins/hyperv` 1.2.1: last release 2024-02, self-signed) breaks or misbehaves | Supply chain | 3 | 3 | 🟠 9 | apply errors, drift, VMs not matching the plan | Exact version pin + lock-file checksums; spike SP-6 before relying on it; small surface (local Hyper-V only) | Vagrant (DEC-004) or PowerShell `New-VM` with the same cloud-init seed | **Closed 2026-12-16**: SP-6 failed; provider removed, PowerShell path adopted (DEC-015) |
| R25 | **SIEM write path uses the indexer admin account** (upstream wazuh-docker design: Filebeat writes with `admin`) | Security | 2 | 3 | 🟡 6 | — | Indexer reachable on 127.0.0.1 only; generated secret; indexer audit log (`security-auditlog-*`) | Dedicated writer user with index/template privileges only | **Closed 2026-12-17**: `pfa-ingest` + role `pfa_ingest_writer` (siem-deployment.md §8) |
| R26 | **Platform depends on WSL mirrored networking + Docker Desktop** (listener inside the WSL VM) | Technical | 2 | 3 | 🟡 6 | Agents `disconnected` after a WSL/Docker update | Rule managed by Terraform; `siem.py health` flags disconnected agents (rule 504 after 2 min) | SP-2: Wazuh in a Hyper-V VM | Open |
| R27 | **PostgreSQL trusts loopback connections inside its pod** (official image initdb default): anyone able to `exec` into `postgres-0` is superuser without a password | Security | 2 | 3 | 🟡 6 | Falco "Terminal shell in container" / K8s audit `pods/exec` on ns data | Remote connections require SCRAM (verified); `exec` needs cluster-admin-level RBAC; detected by Falco + K8s audit | Re-init with `POSTGRES_INITDB_ARGS=--auth-local=scram-sha-256 --auth-host=scram-sha-256` (hardening backlog) | Open (found 2026-12-20) |
| R21 | **Dependence on a machine we don't own** (friend's PC): may be unavailable on demo day, may not allow Hyper-V/Docker installs, mixes in personal data | Capacity | 3 | 4 | 🟠 12 | Owner needs the PC back; install refused | Get the owner's explicit agreement; everything rebuildable from Git (IaC); keep a **single-laptop profile** working as a fallback; no secrets left on that machine | Fall back to the single-laptop profiles (R01 mitigations) + backup video | Open |
| R17 | **Supervisor rejects the local-first approach** as "not cloud enough" | Governance | 2 | 4 | 🟠 8 | Feedback at G0 | Present the local ↔ cloud mapping table + optional AWS track at G0; cite the PFA's own "Cloud privé local" option | Switch the AWS track from optional to mandatory **if** the supervisor or school provides credits/AWS Academy | Open |
| R18 | **Windows Defender quarantines attack tools** | Technical | 4 | 2 | 🟠 8 | Tool binaries disappear | Run tooling in Linux VMs/WSL only | Scoped exclusion folder inside WSL only, documented | Open |
| R19 | **Tool versions incompatible** (Wazuh ↔ Falco/Suricata decoders, k3s ↔ Helm charts) | Technical | 3 | 2 | 🟢 6 | Decoder misses fields | Pin every version in one `versions.md`; upgrade only between sprints | Roll back to the pinned version | Open |
| R20 | **External API limits** (AbuseIPDB free quota, OTX outages) break enrichment during the demo | Technical | 2 | 3 | 🟢 6 | HTTP 429 | Cache 24 h, local budget 900/day, pause on HTTP 429 / `X-RateLimit-Remaining` (Sprint 9, threat-intelligence.md §7-8); a failure never stops detection | Demo with the fixture provider (e2e) | Mitigated |

> Note on R05: the computed score is low because the probability is low, but the impact (legal) is unacceptable, so it is **managed as a red risk**.

## 2. Dependencies

| ID | Dependency | Needed by | Type | Status |
|----|-----------|-----------|------|--------|
| D1 | Docker Desktop + WSL2 (Ubuntu distro) working | S1 | Internal | ✅ Present |
| D2 | Install Terraform (✅ 1.17.2, 2026-12-15), Ansible (in WSL2), Helm, kubectl, qemu-utils (WSL) | S1 | Internal | ⏳ After approval |
| D3 | Hyper-V internal switch + WSL2 mirrored networking | S1 | Internal | ⏳ Spike SP-2 |
| D4 | GitHub account + private repo | S0 | External (free) | ⏳ After approval |
| D5 | AbuseIPDB free API key (OTX deferred, DEC-018) | S9 | External (free registration) | ✅ free key configured 2026-12-21, live lookups verified |
| D6 | Telegram bot token (BotFather) | S6 | External (free) | ⏳ |
| D7 | AWS account on the Free plan (optional track) | S2+ | External | ❓ Eligibility unknown |
| D8 | Supervisor validation of scope + stack | G0 (end of S0) | Governance | ⏳ |
| D9 | Public CloudTrail dataset download (fallback O2) | S3 | External (free) | ⏳ |
| D11 | Hyper-V role enabled (admin + reboot) | First lab apply | Internal | ❌ Not installed (B6) |
| D10 | Rule-to-attack pairing: each rule (S3/S4) depends on its attack procedure being reproducible | S3-S5 | Internal | Planned |

### Critical path
`D8 approval → lab IaC (S1) → log ingestion (S2) → rules (S3-S4) → attack validation (S5) → playbooks (S6) → report/demo (S7)`
Everything optional (AWS track, ML, MISP, Prometheus) sits **off** the critical path.

## 3. Potential blockers

| ID | Blocker | Blocks | Unblock action | Decide by |
|----|---------|--------|----------------|-----------|
| B1 | Stack does not fit in RAM (R01) | S2 onward | SP-4 result → apply profiles or a second machine | End of S1 |
| B2 | ~~Agents cannot reach the manager across Hyper-V/WSL2 (R07)~~ **Resolved 2026-12-16 (DEC-016)** | S2 | SP-2 fallback: Wazuh in a VM | End of S1 week 1 |
| B3 | Falco does not run (R15) | Rules 9-11, scenarios "cryptominer" and "container escape" | SP-1 fallback | End of S1 |
| B4 | Supervisor does not approve the scope (R17) | Everything | Present the mapping table; agree on the AWS track condition | G0 |
| B6 | **Hyper-V role not installed** on the host (found 2026-12-15 when preparing the first apply; Sprint 0 had mistaken the WSL2 hypervisor platform for Hyper-V) | `envs/lab` apply, all VMs | In an elevated PowerShell: `Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V -All`, then **reboot** | Before the first lab apply |
| B5 | No real CloudTrail source (R03) | Optional rules A1-A6 only (not the mandatory 15) | Dataset replay | S2 |
