# infra/terraform/

Full documentation: [docs/cloud-infrastructure.md](../../docs/cloud-infrastructure.md) · costs and teardown: [docs/cloud-cost-and-teardown.md](../../docs/cloud-cost-and-teardown.md).

| Root (`envs/`) | Creates | Needs | Plan result |
|---|---|---|---|
| `lab/` | Hyper-V switch `pfa-lab`, host IP/NAT/firewall, 4 VMs with cloud-init | base image, admin public key; **elevated** terminal for apply (local PowerShell, DEC-015) | 22, applied 2026-12-16 |
| `k8s-baseline/` | Namespaces + PSA, RBAC, NetworkPolicies (`deliberate_weaknesses` toggle) | k3s up, `~/.kube/pfa-lab.kubeconfig` | 34, applied 2026-12-16 |
| `k8s-workloads/` | MinIO (+ bootstrap job: buckets, `shop-api` identity), PostgreSQL, shop-api/frontend + traffic CronJob, Falco, Fluent Bit | k8s-baseline applied; secrets as `TF_VAR_*` (`. scripts/Import-DotEnv.ps1`); lab in **build mode** for image pulls | 19 to add (offline plan 2026-12-17), **not applied** |
| `aws/` *(optional, DEC-001)* | IAM boundary + MFA roles + `/lab/` users, CloudTrail → S3, lab data, SSM decoys, budget | explicit "go", bootstrap admin with MFA, `AWS_PROFILE`, `TF_VAR_account_id` | 39 to add (offline plan) |

Shared modules live in `modules/`; each root has its own local, git-ignored state.

## Commands

```powershell
. .\scripts\Import-DotEnv.ps1                       # secrets → process env vars (never printed)
terraform -chdir=infra/terraform/envs/lab init
terraform -chdir=infra/terraform/envs/lab plan      # apply/destroy ONLY with explicit approval

# AWS review without an account (no API calls):
$env:AWS_ACCESS_KEY_ID='AKIAIOSFODNN7EXAMPLE'; $env:AWS_SECRET_ACCESS_KEY='offline'
terraform -chdir=infra/terraform/envs/aws plan -var offline_plan=true -var account_id=000000000000
```

## Conventions
- Versions: Terraform `>= 1.17.0, < 2.0.0`; providers pinned in each `versions.tf`; `.terraform.lock.hcl` committed with windows_amd64 **and** linux_amd64 checksums (`terraform providers lock -platform=windows_amd64 -platform=linux_amd64`).
- No credentials in code or tfvars: environment variables only (`AWS_PROFILE`, `TF_VAR_*`). No Terraform resource generates passwords or access keys.
- Every variable is typed and validated (RFC 1918 CIDR, IPs inside the subnet, ports, states).
- Tags: `tags`/`labels` maps (Hyper-V notes, K8s labels, AWS `default_tags`).
- `terraform fmt` before committing; `python scripts/validate.py` runs fmt-check + validate on every root (CI too).
