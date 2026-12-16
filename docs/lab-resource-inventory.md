# Lab Resource Inventory

> **Sprint 4 deliverable.** Version 1.0, 2026-12-15. Single list of every resource the project creates, with its **real** state.
> **Legend:** ✅ exists (verified, with date) · 📝 coded + planned (`terraform plan` / `ansible-lint` OK), **not deployed** · ⏳ later sprint · ❌ missing prerequisite.
> Once deployed, regenerate the Terraform part with `terraform -chdir=infra/terraform/envs/<root> state list` and update the state column.

## 1. Host (student laptop)

| Resource | Purpose | State | Logging produced | Notes |
|---|---|---|---|---|
| Hyper-V role (`vmms`) | Runs the lab VMs | ❌ **not installed** (B6) | Hyper-V event logs | Elevated `Enable-WindowsOptionalFeature … Microsoft-Hyper-V -All` + reboot |
| Terraform 1.17.2 | IaC | ✅ 2026-12-15 (winget, user scope) | — | |
| WSL Ubuntu (26.04 LTS) + `qemu-utils`, `python3.14-venv` | Image build, Ansible | ✅ 2026-12-15 | — | Ansible venv `/root/.venvs/pfa-ansible` (ansible-core 2.21.6, ansible-lint 26.11.1) |
| Project `.venv` (Python 3.12) | Validation tooling | ✅ 2026-12-15 | — | git-ignored |
| `C:\pfa-lab\images\ubuntu-24.04-20261017-base.vhdx` | Parent disk of every VM | ✅ 2026-12-15, 2.1 GB, read-only | — | SHA-256 of the source image verified |
| `~/.ssh/pfa_lab_ed25519` (+ `.pub`) | `ops` admin key | ✅ 2026-12-15, ACL = owner only | sshd `Accepted publickey for ops` | Never committed |
| `~/.ssh/pfa_lab_probe_ed25519` (+ `.pub`) | `pfa-probe` test identity key | ✅ 2026-12-15, ACL = owner only | sshd `Accepted publickey for pfa-probe` | Separate from the admin key |
| `.env` | Local secrets (14 generated) | ✅ 2026-12-15, git-ignored | — | `scripts/init_env.py` |
| ~~Local user `pfa-hyperv` + WinRM 127.0.0.1~~ | ~~Terraform → Hyper-V~~ | 🗑️ removed 2026-12-16 by `Bootstrap-Lab.ps1` (DEC-015) | — | no remote Hyper-V channel any more |
| Windows Firewall group "PFA Lab", NetNat `pfa-lab-nat` | Host guardrails | ✅ firewall group present; NAT **removed** 2026-12-16 (run mode, VM egress times out) | Windows Firewall log (optional) | Created by `envs/lab` apply |
| Docker Desktop (engine 29.7.2, WSL 2, mirrored networking) | Platform (Wazuh; n8n, TheHive later) | ✅ running since 2026-12-16 | container logs (json-file 3 × 10 MB) | `python scripts/siem.py up/down` |
| Compose project `pfa-siem`: wazuh.manager, wazuh.indexer, wazuh.dashboard (4.14.11) + 14 named volumes | SIEM (Z2) | ✅ 2026-12-16, health PASS | `siem.py health`; indexer `security-auditlog-*` | [siem-deployment.md](siem-deployment.md) |
| `config/siem/.runtime/` (private CA + node certs, bcrypt hashes, authd.pass) | SIEM secrets at rest | ✅ generated 2026-12-16, git-ignored | — | `siem.py prepare` |
| `C:\pfa-lab\packages\wazuh-agent_4.14.11-1_amd64.deb` | Offline agent package | ✅ SHA-256 = apt index | — | roles/wazuh_agent |
| WSL Hyper-V firewall rule `PFA-Lab-WSL-agents` (1514/1515 from .10/.20/.30) | Agents → SIEM (F1) | ✅ 2026-12-16 (Terraform `host_network`, DEC-016) | — | `Set-LabHostNetwork.ps1` |

## 2. Lab network and VMs: `infra/terraform/envs/lab` (18 resources, 📝)

| Resource | Address | Spec | Logging produced (LS) |
|---|---|---|---|
| `hyperv_network_switch.lab` (Internal `pfa-lab`) | 10.10.10.0/24, host .1 | private; NAT only in build mode | — |
| `terraform_data.host_network` | host vNIC, NAT, firewall | via `Set-LabHostNetwork.ps1` | — |
| vm-bastion (VM + differencing disk + seed VHDX) | 10.10.10.10 | 1 vCPU, 768/512/1024 MB, Gen2 Secure Boot | LS-01, LS-02, LS-03, LS-19 |
| vm-web | 10.10.10.20 | 1 vCPU, 1024/512/1536 MB, mirroring **destination** | LS-01..05, LS-19 |
| vm-k3s | 10.10.10.30 | 2 vCPU, 2560/2048/3072 MB, mirroring source | LS-01..03, LS-06, LS-19 (+ LS-07..11, 13 later) |
| vm-attacker | 10.10.10.66 | 1 vCPU, 768/512/1024 MB, **Off** by default | none (adversary) |

## 3. Host configuration on the VMs: `infra/ansible/logging.yml` (📝, ansible-lint production profile: 0 failures)

| Item | Hosts | Detail |
|---|---|---|
| auditd + `50-pfa.rules` | bastion, web, k3s | keys `identity`, `privilege`, `identity_tools`, `sshd_config`, `ssh_keys`, `credential_read` (bastion: devops kubeconfig), `pfa_canary`, `audit_config`, `logging_config`, `log_tamper`, `root_cmd`, `kernel_modules` |
| `/etc/pfa/audit-canary` | bastion, web, k3s | benign canary for the probe |
| journald drop-in | bastion, web, k3s | persistent, 7 d / 300 MB |
| `/var/log/pfa` + logrotate | bastion, web, k3s | 0750 root, 3 days |
| k3s v1.36.6+k3s1 (SHA-256 pinned) + audit policy + secrets encryption | k3s | audit log `/var/lib/rancher/k3s/server/logs/audit.log` (0600) |
| Suricata (HOME_NET, `lab0`, community-id, flow records) | web | `/var/log/suricata/eve.json` |

## 4. Kubernetes objects: `infra/terraform/envs/k8s-baseline` (34 resources, 📝, needs the cluster)

| Kind | Objects |
|---|---|
| Namespaces (7) | shop (baseline), ci (privileged = V-04), data, storage, security (baseline), monitoring (privileged), soar (restricted) |
| ServiceAccounts (5) | shop/shop-api, ci/ci-runner, soar/soar-responder, security/cspm-reader, security/**logging-probe** |
| ClusterRoles (3) + bindings | pfa-soar-containment (RoleBindings in shop, ci only), pfa-cspm-reader (no secrets), pfa-ci-overprivileged (**V-03**, toggle) |
| Role + RoleBinding | security/logging-probe → `get` configmap `audit-canary` only |
| ConfigMap | security/audit-canary |
| NetworkPolicies (12) | default-deny + DNS in shop/ci/data/storage; shop app flows; postgres ingress; minio flows; ci → API server |

## 5. Optional AWS track: `infra/terraform/envs/aws` (42 resources, 📝 offline plan, **not activated**)

| Module | Resources | Logging role |
|---|---|---|
| account-guardrails | budget USD 1, account S3 Block Public Access, password policy | cost tripwire |
| audit-trail | trail bucket (+ BPA, ownership, SSE-S3, lifecycle 7 d, policy: CloudTrail + access-log delivery + TLS-only), **CloudTrail multi-region** (management R+W; optional lab-data data events) | LS-14, stores LS-18 |
| lab-data | lab-data bucket (+ BPA, ownership, SSE-S3), **server access logging**, 3 synthetic objects, 5 SSM decoys | source of LS-18; data-event target |
| iam-baseline | boundary, operators group + 2 users, roles PfaLabAdmin / PfaAttackSim, users wazuh-cloudtrail-reader, soar-responder, dev-bob, **logging-probe** (+ policies) | IAM activity → LS-14 |

## 6. Identities (all planes)

| Identity | Plane | Privilege | Purpose | State |
|---|---|---|---|---|
| `admin` (indexer) | SIEM | all_access, break-glass; Filebeat writer (R25) | bootstrap | ✅ 2026-12-16, secret in `.env` |
| `kibanaserver` (indexer) | SIEM | dashboard service | dashboard | ✅ |
| `pfa-viewer` (indexer) | SIEM | `readall_and_monitor` + `kibanauser`, no write | analysts, health, verifier | ✅ (write → 403 tested) |
| `wazuh-wui` (manager API) | SIEM | API administrator | dashboard app, `siem.py` | ✅ |
| agents vm-bastion / vm-web / vm-k3s | SIEM | per-agent key (AES), enrolled with password | collection | ✅ active, 4.14.11 |
| `us` (Windows) | host | admin (UAC) | operator | ✅ |
| ~~`pfa-hyperv`~~ | host | — | removed (DEC-015): Terraform drives Hyper-V from the elevated terminal | 🗑️ |
| `ops` | VMs | sudo, key-only | admin, Ansible | 📝 |
| `pfa-probe` | VMs (not attacker) | none, key-only | benign test events | 📝 |
| `devops` | vm-bastion | weak password + NOPASSWD sudo (**V-01/V-02**) | attack target | ⏳ Ansible `weaknesses` role |
| k3s admin kubeconfig | K8s | cluster-admin (break-glass, Z0) | operator | 📝 written by `roles/k3s` |
| `security/logging-probe` | K8s | one ConfigMap | benign audit events | 📝 |
| `soar/soar-responder`, `security/cspm-reader`, `shop/shop-api`, `ci/ci-runner` | K8s | see cloud-infrastructure.md §6.2 | platform / workload | 📝 |
| `pfa-operators` (operator-a/b), PfaLabAdmin, PfaAttackSim | AWS | MFA, 1 h, bounded | operators | 📝 |
| `/lab/probes/logging-probe` | AWS | self-read, `canary/*` | benign CloudTrail events | 📝 |
| `/lab/platform/*`, `/lab/targets/dev-bob` | AWS | bounded | platform / target | 📝 |

## 7. Log stores and retention

| Store | Location | Retention | State |
|---|---|---|---|
| K8s API audit | vm-k3s `/var/lib/rancher/k3s/server/logs/` | 7 d, 5 × 100 MB | ✅ verified 2026-12-16 (probe 200 + 403 found in ≤ 1 s) |
| auditd | each VM `/var/log/audit/` | 5 × 50 MB | ✅ verified 2026-12-16 |
| journald / auth / kernel (ufw) | each VM | 7 d / 300 MB | ✅ verified 2026-12-16 |
| Suricata | vm-web `/var/log/suricata/eve.json` | package logrotate | ✅ verified 2026-12-16 (flow in 62-72 s) |
| Normalised collector files | vm-k3s `/var/log/pfa/` | 3 d | 📝 |
| **SIEM alerts** | indexer `wazuh-alerts-4.x-*` | 7 d (ISM `pfa-retention-7d`) | ✅ 2026-12-16, every source searchable (31 PASS) |
| SIEM monitoring / indexer audit | `wazuh-monitoring-*`, `wazuh-statistics-*`, `security-auditlog-*` | 7 d (ISM) | ✅ |
| SIEM archives (campaigns only) | `wazuh-archives-*` | 3 d (ISM `pfa-retention-3d`) | off by default |
| Manager alert files / internal logs | volume `wazuh_logs` | 7 d (pruned by bootstrap / `keep_log_days`) | ✅ |
| CloudTrail + S3 access logs | `s3://pfa-lab-trail-<acct>/` | 7 d lifecycle | 📝 (optional) |
| Verification evidence | `reports/raw/logging-verification-*.json` | local, git-ignored | ✅ (2026-12-16 10:34 run: VERIFIED, 23 PASS) |
