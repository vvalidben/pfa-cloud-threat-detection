# infra/terraform/

One root module per concern, each with its own (local, git-ignored) state:

| Root module | Manages | Providers |
|---|---|---|
| `k8s/` | Namespaces, PSA labels, RBAC (incl. deliberate V-03), NetworkPolicies, workloads, Falco and Fluent Bit Helm releases, CronJobs | kubernetes, helm |
| `minio/` | Buckets, policies, users (incl. deliberate V-06), audit webhook settings | minio (community) |
| `aws/` *(optional, DEC-001)* | IAM `/lab/` identities, permission boundary, CloudTrail trail, S3 buckets, SSM parameters, budget alarm | aws |

## Conventions
- `versions.tf` pins Terraform and every provider; `.terraform.lock.hcl` **is** committed.
- No remote backend. Local state is git-ignored; it holds lab-only secrets (`random_password`) and is destroyed with the lab.
- Inputs via `variables.tf` + `*.tfvars.example`; real `*.tfvars` stay local.
- `terraform fmt` before committing; CI runs `fmt -check` and `validate` on every root module.
- The `aws/` module is applied only after the explicit "go" for the AWS track and always ends with `terraform destroy`.

```bash
terraform -chdir=infra/terraform/k8s init
terraform -chdir=infra/terraform/k8s plan
```
