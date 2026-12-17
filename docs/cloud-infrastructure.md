# Cloud Infrastructure (Terraform)

> **Sprint 3 deliverable** (DEL-03 infrastructure as code, PH1-01, PH1-05). Version 1.0, 2026-12-15.
> **Status:** code complete; `terraform fmt`, `validate` and `plan` run successfully. **Nothing applied.** `terraform apply` and `terraform destroy` are run only with the student's explicit approval.
> Design: [architecture.md](architecture.md) (DEC-013). Costs and teardown: [cloud-cost-and-teardown.md](cloud-cost-and-teardown.md). Decision: DEC-014 ([decision-log.md](decision-log.md)).

---

## 1. How the sprint tasks map to the approved architecture

The approved design is a **local private cloud** on Hyper-V, plus an **optional, compute-free AWS control plane** (DEC-001). Generic cloud terms therefore map as follows:

| Sprint task | Implementation | Where |
|---|---|---|
| 1. Terraform providers | `hashicorp/local` ~> 2.9.1 (lab; Hyper-V objects via `terraform_data` + local PowerShell, DEC-015), `hashicorp/kubernetes` ~> 3.6.0, `hashicorp/aws` ~> 6.74.0; Terraform >= 1.17, < 2.0; lock files for windows_amd64 + linux_amd64 | `envs/*/versions.tf`, `.terraform.lock.hcl` |
| 2-3. Network, "VPC" and subnets | Internal Hyper-V switch `pfa-lab` = lab VPC, subnet 10.10.10.0/24 (RFC 1918 enforced), host gateway .1, NAT only in build mode; k3s pod/service networks 10.42/16, 10.43/16 | `modules/hyperv-lab-network`, `infra/host/Set-LabHostNetwork.ps1` |
| 4. Security groups and firewall | Three layers: **host** Windows Firewall, **guest** ufw default-deny per VM (each VM's "security group" as a typed variable), **Kubernetes** NetworkPolicies default-deny. On AWS: account-wide S3 Block Public Access and TLS-only bucket policies (no VPC on AWS by design) | `envs/lab/variables.tf` (`vms[*].ingress`), `modules/k8s-baseline/network-policies.tf`, `modules/aws-*` |
| 5. Virtual machines | 4 Hyper-V Gen 2 VMs, Secure Boot, dynamic memory, cloud-init, differencing disks on a verified Ubuntu 24.04 image | `modules/hyperv-vm` |
| 6-7. IAM roles, policies, least privilege | Hyper-V changes only from the operator's elevated terminal (UAC), no remote channel; Linux `ops` key-only; Kubernetes RBAC (scoped SOAR and CSPM roles); AWS permission boundary, MFA roles, `/lab/` identities | §5 |
| 8. Secure administrative access | SSH keys only, no WinRM or other remote Hyper-V channel (DEC-015), kubeconfig kept in Z0, AWS MFA + 1 h sessions; **no admin interface listens on a non-loopback host interface** | §6 |
| 9. Parameterisation | Typed, validated variables; secrets only from environment variables | §7 |
| 10. Tagging | Common tag map on every resource type that supports it | §8 |
| 11. Outputs | IPs, SSH commands, effective security groups, Ansible inventory, role ARNs, token commands | §9 |
| 12. Dependencies | Tools, host preparation, external services, apply order | §10 |

---

## 2. Code layout

```
infra/terraform/
  envs/                         root modules: one state each, applied separately
    lab/                        Hyper-V network + 4 VMs                    (18 resources)
    k8s-baseline/               namespaces, PSA, RBAC, NetworkPolicies     (30 resources)
    aws/                        OPTIONAL: IAM, CloudTrail, S3, SSM, budget (39 resources)
  modules/
    hyperv-lab-network/         switch + host IP/NAT/firewall (via infra/host script)
    hyperv-vm/                  cloud-init seed (FAT CIDATA VHDX), differencing disk, VM (via infra/host script)
    k8s-baseline/               namespaces.tf, rbac.tf, network-policies.tf
    aws-account-guardrails/     budget, account S3 BPA, password policy
    aws-audit-trail/            multi-region CloudTrail → private encrypted S3
    aws-lab-data/               private bucket with synthetic objects, SSM decoys
    aws-iam-baseline/           permission boundary, operators, MFA roles, /lab/ users
infra/host/
  Bootstrap-Lab.ps1             one-time, self-elevating: Hyper-V role, legacy WinRM cleanup, first lab apply
  prepare-base-image.sh         one-time (WSL): pinned + SHA-256-verified Ubuntu image → VHDX
  Set-LabHostNetwork.ps1        called by Terraform: switch, host IP, NAT (build mode), firewall
  Set-LabVm.ps1                 called by Terraform: VM create/power/remove, seed disk, Secure Boot, mirroring
```

<!-- diagram: 08-terraform-dependencies -->
```mermaid
flowchart LR
  subgraph PREP["One-time host preparation · elevated · approval needed"]
    P1["Bootstrap-Lab.ps1 · self-elevating<br/>Hyper-V role · no remote channel (DEC-015)"]
    P2["prepare-base-image.sh · WSL<br/>Ubuntu 24.04 · SHA-256 pinned"]
    P3["scripts/init_env.py + Import-DotEnv.ps1<br/>secrets in .env · env vars"]
  end

  subgraph LAB["envs/lab · Terraform · 22 resources · applied"]
    N["module hyperv-lab-network<br/>switch pfa-lab · host IP · NAT · firewall"]
    V["module hyperv-vm × 4<br/>cloud-init seed VHDX · differencing disk · VM<br/>local PowerShell via terraform_data"]
    N --> V
  end

  ANS["Ansible · Sprint 4<br/>auditd · journald · Suricata · k3s + audit policy"]

  subgraph K8S["envs/k8s-baseline · 34 resources"]
    K["module k8s-baseline<br/>namespaces + PSA · RBAC · NetworkPolicies"]
  end

  subgraph AWS["envs/aws · optional · 42 resources"]
    G["aws-account-guardrails<br/>budget · S3 BPA · password policy"]
    T["aws-audit-trail<br/>CloudTrail multi-region → S3"]
    D["aws-lab-data<br/>S3 synthetic · SSM decoys"]
    I["aws-iam-baseline<br/>boundary · MFA roles · /lab/ users"]
    T --> I
    D --> I
  end

  GO{{"explicit go<br/>DEC-001"}}

  P1 & P2 & P3 --> LAB
  LAB --> ANS --> K8S
  GO -.-> AWS
```
<!-- /diagram -->

---

## 3. Network ("VPC" and subnets)

| Element | Value | Private by default because |
|---|---|---|
| Lab "VPC" | Hyper-V **Internal** switch `pfa-lab` | Internal switches are not bridged to any physical NIC |
| Subnet | 10.10.10.0/24 (validation rejects non-RFC 1918 ranges) | Not routable from the LAN or Internet |
| Gateway | Host vEthernet 10.10.10.1 | Set by `Set-LabHostNetwork.ps1` |
| Internet egress | NetNat `pfa-lab-nat` **only when `lab_mode = "build"`** (default `run` = none) | Run mode has no route out (SC-33) |
| VM addressing | Static IPs via cloud-init netplan, matched to a deterministic MAC (`00:15:5D:0A:0A:<octet>`) | No DHCP server on the segment; DHCP and router guards ON |
| Pod / service networks | 10.42.0.0/16 / 10.43.0.0/16 (k3s defaults) | Internal to vm-k3s |

`lab_mode` is the build/run switch of [architecture §4.3](architecture.md#43-operating-modes): `terraform apply -var lab_mode=build` before installs, then back to `run`.

---

## 4. Firewalls ("security groups")

### 4.1 Host (Windows Defender Firewall, group "PFA Lab")

| Rule | Direction | Source → destination | Purpose |
|---|---|---|---|
| Allow TCP 1514, 1515 | inbound | .10, .20, .30 → host vEthernet | Wazuh agents (F1) |
| Block all | inbound | .66 (attacker) → host | F11 denied, and a block rule overrides any allow |
| (default) | inbound | everything else | blocked by the default inbound policy |

### 4.2 Guest firewall per VM (ufw, default deny inbound)

Each VM's allow-list is data in `envs/lab/variables.tf → vms[*].ingress`, rendered into cloud-init (`terraform output security_groups` shows the effective rules).

| VM | Inbound allowed | Outbound to host | Notes |
|---|---|---|---|
| vm-bastion .10 | 22/tcp from 10.10.10.0/24 | 1514, 1515 only | SSH is the deliberate entry point (V-01 added later by Ansible) |
| vm-web .20 | 22/tcp from host; 80/tcp from lab | 1514, 1515 only | Suricata sensor (port-mirroring destination) |
| vm-k3s .30 | 22/tcp from host; 6443, 30900, 30432 from lab | 1514, 1515 only | API and NodePorts exposed to the lab by design (F5, F10, V-07) |
| vm-attacker .66 | 22/tcp from host | **none** | Explicitly cut off from the host |

### 4.3 Kubernetes NetworkPolicies (default deny ingress + egress)

| Namespace | Allowed |
|---|---|
| shop | intra-namespace; egress → data:5432, storage:9000; DNS |
| data | ingress 5432 from shop and from 10.10.10.0/24 (NodePort exposure, V-07); DNS |
| storage | ingress 9000 from shop and from the lab subnet; egress → monitoring:8888 (MinIO audit → Fluent Bit); DNS |
| ci | egress → API server (10.10.10.30:6443, 10.43.0.1:443); DNS |

### 4.4 AWS (optional track)
There is **no VPC**: the track creates no compute, so there is no network to protect. Data-plane exposure is controlled by:
- account-wide **S3 Block Public Access**;
- per-bucket Block Public Access;
- `BucketOwnerEnforced` ownership;
- SSE-S3 encryption;
- a bucket policy denying non-TLS access.

---

## 5. Virtual machines

| VM | vCPU | Memory (startup / min / max MB) | Default state | Port mirroring | Role |
|---|---|---|---|---|---|
| vm-bastion | 1 | 768 / 512 / 1024 | Running | Source | SSH jump host, initial-access target |
| vm-web | 1 | 1024 / 512 / 1536 | Running | Destination | Legacy web + Suricata sensor |
| vm-k3s | 2 | 2560 / 2048 / 3072 | Running | Source | k3s node (MinIO, PostgreSQL, apps) |
| vm-attacker | 1 | 768 / 512 / 1024 | **Off** | None | On-demand attack tooling |

Common to all VMs:
- **Hardware:** Generation 2, Secure Boot (`MicrosoftUEFICertificateAuthority`), MAC spoofing off, DHCP/router guard on.
- **Disk:** a differencing disk on the read-only base image `ubuntu-24.04-20261017-base.vhdx` (SHA-256 pinned in `prepare-base-image.sh`).
- **cloud-init (NoCloud seed: 64 MB FAT32 VHDX labelled `CIDATA`, DEC-015):**
  - hostname, UTC, static IP;
  - user `ops` with your public key only, locked password, sudo;
  - sshd drop-in: no root login, no password or keyboard-interactive auth;
  - ufw rules; tags written to `/etc/pfa/tags.json`.
- **Weaknesses:** cloud-init creates **no deliberate weaknesses**. Those are added later, explicitly and auditably, by the Ansible role `weaknesses`.

**Port mirroring** (`enable_port_mirroring = true`) copies bastion and k3s traffic to vm-web, so Suricata sees the whole lab. This addresses architecture limitation AL-06 at zero cost.

---

## 6. Identities, least privilege and administrative access

### 6.1 Who can administer what

| Interface | Bound to | Authentication | Exposure |
|---|---|---|---|
| Hyper-V API (Terraform) | `local-exec` → `Set-LabVm.ps1` / `Set-LabHostNetwork.ps1` in the operator's elevated terminal; **no listener** (WinRM removed, DEC-015) | Windows UAC | none |
| Host network/firewall changes | `local-exec` in the operator's elevated terminal | Windows UAC | none |
| VM SSH | lab switch only | `ops` + ed25519 key (`~/.ssh/pfa_lab_ed25519`), no passwords; port 22 limited to the host on web/k3s/attacker | lab only |
| Kubernetes API | 10.10.10.30:6443 (lab only) | break-glass admin kubeconfig kept in Z0 (`~/.kube/pfa-lab.kubeconfig`); SOAR gets a 24 h bound token | lab only |
| AWS | AWS APIs | IAM users `/pfa/operators/*`: MFA required, can only manage their own credentials and assume roles; roles max 1 h | Internet (AWS), MFA-gated |
| Wazuh, n8n, TheHive UIs | 127.0.0.1 (next sprints) | named accounts | none |

### 6.2 Kubernetes RBAC (`modules/k8s-baseline/rbac.tf`)

| Identity | Rights | Scope |
|---|---|---|
| `shop/shop-api` | none (`automountServiceAccountToken: false`) | — |
| `soar/soar-responder` | NetworkPolicies CRUD; `deployments/scale`, `statefulsets/scale` update; pods and logs read | RoleBindings in `shop` and `ci` **only**; no secrets, no RBAC, no cluster scope |
| `security/cspm-reader` | cluster read-only, **secrets excluded** | ClusterRoleBinding |
| `ci/ci-runner` | **V-03 (deliberate):** secrets/configmaps read cluster-wide, pods + exec, create (Cluster)RoleBindings, `bind` on clusterroles | only when `deliberate_weaknesses = true` |

Pod Security Admission:
- `restricted` on `soar`;
- `baseline` on `shop`, `data`, `storage`, `security`;
- `privileged` on `monitoring` (Falco);
- `ci` is `privileged` only with deliberate weaknesses on (V-04).

Every namespace also **warns and audits at `restricted`**.

**Hardened comparison:** `terraform plan -var deliberate_weaknesses=false` → 28 resources instead of 30. V-03 is gone and `ci` falls back to `baseline`. The same code can show the "prevented" state next to the "detected" one.

### 6.3 AWS IAM (`modules/aws-iam-baseline`, optional)

| Principal | Permissions | Guardrails |
|---|---|---|
| **Permission boundary `PfaLabBoundary`** | Ceiling: IAM, STS, S3, CloudTrail, a few SSM/KMS read actions | **Denies** EC2 run/start, NAT, Elastic IP, Lambda create, EKS, ECS, RDS, Lightsail, SageMaker, Elastic Beanstalk, Secrets Manager create, GuardDuty, KMS key create, CloudTrail data/insight selectors; **one region only** |
| `pfa-operators` group (operator-a/b) | Manage own password/MFA; `sts:AssumeRole` on the two roles **with MFA** | boundary |
| Role `PfaLabAdmin` | Manage `/lab/*` users and policies, lab data, lab SSM parameters; read IAM/CloudTrail; view budget | MFA trust, 1 h, boundary |
| Role `PfaAttackSim` | Stratus Red Team's own `stratus-red-team-*` resources; discovery | **Explicit deny** on stopping/deleting/updating *our* trail or touching its bucket; MFA, 1 h, boundary |
| `/lab/platform/wazuh-cloudtrail-reader` | `s3:ListBucket` (prefix `AWSLogs/<acct>`) + `s3:GetObject` on trail logs | boundary |
| `/lab/platform/soar-responder` | `iam:UpdateAccessKey/ListAccessKeys` on `/lab/targets/*`; revert lab-data bucket policy | boundary |
| `/lab/targets/dev-bob` | read lab data; **with weaknesses:** `s3:*`, SSM read, IAM list/get (mirror of V-06) | boundary still applies |

**No access keys are created by Terraform**, so no secret ever lands in the state. Per-session keys are created from the CLI and deleted at teardown ([cloud-cost-and-teardown.md §4](cloud-cost-and-teardown.md#4-teardown-procedures)).

**Bootstrap:** the first `apply` of `envs/aws` (and any later change to roles or the boundary) must run as a **temporary bootstrap admin**:
1. Create an IAM user with AdministratorAccess and MFA, from the root account (root itself is never used for Terraform).
2. Apply.
3. Deactivate its access key right after.

The bounded roles intentionally cannot modify the boundary or themselves.

---

## 7. Parameterisation and secrets

| Root | Key variables (all typed and validated) | Secret inputs (environment only) |
|---|---|---|
| lab | `lab_mode` (build/run), `lab_cidr`, `host_ip` (= first host of the CIDR), `vms` (IP must be in the CIDR and unique, at most one attacker, sizing, state, mirroring, `ingress`, host egress), `base_image_path`, `enable_port_mirroring`, `wsl_mirrored_platform` (default true: scoped WSL Hyper-V firewall rule for the agent ports, DEC-016), `tags` | none (no Hyper-V credential since DEC-015); `TF_VAR_admin_ssh_public_key` is public |
| k8s-baseline | `kubeconfig_path`, `kube_context`, `deliberate_weaknesses`, `lab_cidr`, `node_ip`, `service_cidr`, `labels` | the kubeconfig file (outside the repo) |
| aws | `account_id` (12 digits), `region`, `offline_plan`, `operator_names`, `budget_limit_usd`, `budget_alert_emails`, `deliberate_weaknesses`, `tags` | `AWS_PROFILE` session; `TF_VAR_account_id`, `TF_VAR_budget_alert_emails` |

Load secrets for a session with `. .\scripts\Import-DotEnv.ps1`. It sets process-scoped variables only and never prints values. No credential appears in code, tfvars examples or state:
- the lab root generates no passwords;
- the AWS root creates no keys;
- Kubernetes uses an external kubeconfig.

---

## 8. Tagging

| Resource kind | How | Keys |
|---|---|---|
| Hyper-V VMs, switch | `notes` (JSON) + `/etc/pfa/tags.json` inside the guest | `project`, `environment`, `owner`, `managed_by`, `data_classification`, `cost_center`, `component`, `zone` (+ `name`, `ip` on VMs) |
| Kubernetes objects | labels | `app.kubernetes.io/part-of`, `app.kubernetes.io/managed-by`, `pfa.lab/environment`, `pfa.lab/data-classification`, `pfa.lab/zone`; deliberate weaknesses carry `pfa.lab/deliberate-weakness` |
| AWS | provider `default_tags` on every taggable resource | the same keys plus `track = optional-aws`; `dev-bob` carries `deliberate_weakness` |

Tags make teardown verifiable. For example, `aws resourcegroupstaggingapi get-resources --tag-filters Key=project,Values=pfa-cloud-threat-detection` must return nothing after destroy.

---

## 9. Outputs

| Root | Outputs |
|---|---|
| lab | `lab_mode`, `internet_egress`, `switch_name`, `host_ip`, `vms` (ip/mac/state), `ssh_commands`, `security_groups` (effective ufw rules), `ansible_inventory` (YAML, pipe to `infra/ansible/inventory/local-hosts.yml`) |
| k8s-baseline | `namespaces` (PSA level), `service_accounts`, `deliberate_weaknesses`, `soar_token_command` |
| aws | `console_signin_url`, `role_arns`, `permission_boundary_arn`, `lab_users`, `cloudtrail`, `lab_data_bucket`, `budget`, `assume_role_example` |

---

## 10. Dependencies

### 10.1 Tools
- **Terraform 1.17.2:** installed with `winget install Hashicorp.Terraform --version 1.17.2`.
- **Providers:** pinned by the lock files.
- **WSL Ubuntu with `qemu-utils`:** for the base image.
- **PowerShell 5.1+.**
- **Hyper-V:** enabled.
- **kubectl:** for the token command.
- **AWS CLI v2:** optional track only.

### 10.2 Host preparation (one-time, elevated, requires approval because it changes the host)
0. **Enable the Hyper-V role** (not installed on the reference laptop, B6): elevated `Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V -All`, then reboot. Check with `Get-Service vmms`.
1. `python scripts/init_env.py` creates `.env` (generated secrets; no Hyper-V credential is needed any more).
2. `powershell -File infra/host/Bootstrap-Lab.ps1` does steps 0, the legacy WinRM cleanup and the first `envs/lab` apply in one go (self-elevating, resumes after the restart). It logs to `C:\pfa-lab\logs\`.
3. `bash infra/host/prepare-base-image.sh` (WSL) builds the verified base VHDX in `C:\pfa-lab\images`.
4. `ssh-keygen -t ed25519 -f ~/.ssh/pfa_lab_ed25519` creates the operators' key pair (the private key never leaves the host).

### 10.3 Apply order (each step only on explicit approval)
1. **`envs/lab`**, from an **elevated** terminal (the host script needs it): `lab_mode=build` for the first boot and installs.
2. **Ansible** (next sprint): k3s with the audit policy, agents, deliberate weaknesses. Then copy the kubeconfig to `~/.kube/pfa-lab.kubeconfig`.
3. **`envs/k8s-baseline`**.
4. **`envs/lab`** again with `lab_mode=run`, which removes the NAT.
5. **`envs/aws`:** only after G2 and the explicit "go"; bootstrap admin (§6.3).

### 10.4 External services
- **Terraform Registry:** downloads the providers.
- **cloud-images.ubuntu.com:** the base image.
- **AWS:** optional track only.

The lab itself needs the Internet only in build mode.

---

## 11. Plan results (2026-12-15)

| Root | Command | Result |
|---|---|---|
| lab | `terraform plan` (throwaway public key) | 2026-12-15, provider design: 18 to add. **Re-planned 2026-12-16 after DEC-015: 22 to add** (switch, host network, 4 × seed file + VM + power). Rendered cloud-init reviewed. |
| k8s-baseline | `terraform plan` against an unreachable preview kubeconfig | **30 to add** (28 with `deliberate_weaknesses=false`): 7 namespaces, 4 service accounts, 3 cluster roles, 2 cluster role bindings, 2 role bindings, 12 network policies |
| aws | `terraform plan -var offline_plan=true` with dummy credentials (no AWS account, no AWS API call) | **39 to add**: no compute, no VPC, no billable data events |

`terraform fmt -check` and `terraform validate` pass on all three roots. They run locally through `python scripts/validate.py` and in CI.

**What a plan cannot prove** (spike **SP-6**, first thing at apply time):
- that the community Hyper-V provider builds the seed ISO and Gen 2 VM as specified on this Windows build (**it did not**: DEC-015);
- that the Ubuntu cloud image boots with Secure Boot and picks up the NoCloud seed;
- that ufw is present in the image;
- that `Set-LabHostNetwork.ps1` behaves as expected.

The k8s-baseline plan must be re-run against the real cluster.

### 11.1 Apply results (2026-12-16, approved: `envs/lab` only)

| Root | Result |
|---|---|
| lab | **Applied** with `lab_mode=build` (then switched to **`run`** on 2026-12-16 after approval: only `host_network` replaced, NAT removed, VM egress to 1.1.1.1 times out, logging re-verified, `plan` = no changes): 22 resources (switch, host network, 4 × seed file + VM + power). bastion, web and k3s running; attacker off. SP-6 failed on the provider path and was resolved by DEC-015 (local PowerShell). Smoke test on the 3 running VMs: cloud-init done, password and root SSH off, ufw default-deny with logging, `pfa-probe` present, tags written. |
| k8s-baseline | **Applied** 2026-12-16 after explicit approval: plan against the real cluster = 34 to add, 0 change, 0 destroy (identical to the reviewed plan); apply 34 added. `deliberate_weaknesses=true` (V-0x `ci_overprivileged`) |
| aws | Not applied (awaiting G2 + explicit approval) |
| k8s-workloads | **Prepared 2026-12-17, not applied**: `validate` OK, offline plan 19 to add (Falco 9.2.2, Fluent Bit 0.59.0, MinIO/PostgreSQL StatefulSets, shop apps, traffic CronJob, MinIO bootstrap job, `storage-internal` NetworkPolicy). Apply needs the VMs (UAC) and build mode (images); approved by the student |

---

## 12. Risks specific to this sprint

| Risk | Mitigation |
|---|---|
| ~~Community Hyper-V provider~~ | **Closed by DEC-015**: SP-6 failed (Hyper-V cmdlets denied to the non-admin identity over WinRM); the provider was replaced by local PowerShell (R24) |
| ~~WinRM as a new management interface~~ | **Closed by DEC-015**: listener, certificate and `pfa-hyperv` user removed by `Bootstrap-Lab.ps1` (TP-16, SC-17) |
| Terraform cannot see drift inside Hyper-V objects (they are `terraform_data`) | Replacement is triggered by hardware/seed changes; `Get-VM` checks in lab-resource-inventory.md |
| `local-exec` needs an elevated terminal | Documented; script is idempotent, has no secrets, refuses to run unelevated |
| Deliberate weaknesses toggled by mistake in a "hardened" demo | Single boolean per root, visible in outputs (`deliberate_weaknesses`) |
