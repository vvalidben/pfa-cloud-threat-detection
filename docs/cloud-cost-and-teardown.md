# Cloud Cost and Teardown

> **Sprint 3 deliverable.** Version 1.0, 2026-12-15. Applies to everything in `infra/terraform/`.
> **Rules:** `terraform apply` and `terraform destroy` are executed **only with the student's explicit approval**. The mandatory scope must stay at **USD 0** (CON-07).
> Prices were checked on 2026-12-15 against AWS pricing pages; figures marked *indicative* could not be confirmed for eu-west-3 and must be re-checked at activation ([S3 pricing](https://aws.amazon.com/s3/pricing/), [CloudTrail pricing](https://aws.amazon.com/cloudtrail/pricing/), [AWS Budgets pricing](https://aws.amazon.com/aws-cost-management/aws-budgets/pricing/)).

---

## 1. Summary

| Scope | Expected monthly cost | Worst realistic case | Notes |
|---|---|---|---|
| **Local lab** (`envs/lab`, `envs/k8s-baseline`) | **USD 0** | USD 0 | Runs on the students' own hardware; costs are electricity, disk and RAM |
| **Optional AWS track** (`envs/aws`) on the **Free plan** | **USD 0 billed** (a few cents consumed from credits) | USD 0 billed | Free-plan accounts are not charged; usage draws from credits |
| Optional AWS track on a **paid** account | ≈ USD 0.05-0.20 | < USD 1 (budget alarm at 1 % = USD 0.01 and 100 %) | Only if the student explicitly accepts it (DEC-001) |

---

## 2. Local lab: non-monetary costs

| Resource | Consumption | Control |
|---|---|---|
| RAM | ~5.5 GB for the 4 VMs at startup (attacker off by default); dynamic memory can grow to 6.6 GB | `vms[*].memory_mb`, attacker `state = "Off"`; architecture §9 profiles |
| Disk | Base image **2.1 GB** measured (virtual 20 GB) + differencing disks, typically 2-6 GB each → **~10-25 GB** in `C:\pfa-lab` | Differencing disks share the read-only base; deleting a VM frees its disk |
| Network | Downloads in build mode only (packages, images) | `lab_mode = "run"` removes the NAT |
| Electricity / laptop wear | VMs running continuously | Stop VMs between sessions (§4.1) |

There are **no** cloud accounts, subscriptions or licences in the local lab.

---

## 3. Optional AWS track: every potential cost

### 3.1 Resources created by `envs/aws`

| Resource | Pricing model | Expected usage | Expected cost |
|---|---|---|---|
| IAM users, group, roles, policies, password policy | Free | 5 users, 2 roles | **0** |
| S3 account-level Block Public Access | Free | 1 | **0** |
| AWS Budgets (one cost budget, e-mail alerts, **no actions**) | Budgets without actions are free | 1 | **0** |
| CloudTrail trail (multi-region, **management events only**) | **First copy of management events free**; additional copies USD 2.00 / 100k events; data events USD 0.10 / 100k (none configured) | 1 trail = the first copy | **0** |
| S3 trail bucket: storage | S3 Standard, *indicative* ≈ USD 0.024 / GB-month | < 50 MB (7-day lifecycle) | ≈ 0.001 |
| S3 trail bucket: PUTs by CloudTrail | *Indicative* ≈ USD 0.005 / 1,000 PUT | ~5-10k log files / month (one per active region every ~5 min) | ≈ 0.03-0.05 |
| S3 GET/LIST by the Wazuh reader | *Indicative* ≈ USD 0.0004 / 1,000 GET, ≈ 0.005 / 1,000 LIST | polling every 5 min during sessions | ≈ 0.01-0.05 |
| S3 lab-data bucket (3 synthetic objects) | as above | < 1 KB | ≈ 0 |
| SSM Parameter Store, **Standard** tier SecureString (5) | Standard parameters free; uses AWS-managed key `aws/ssm` (no key fee; KMS requests within the free 20k/month) | 5 params, a few reads | **0** |
| Data transfer out (Wazuh downloading logs to the laptop) | 100 GB / month free to the Internet | MBs | **0** |

### 3.2 Temporary costs created during attack simulation

| Activity | Cost | Control |
|---|---|---|
| Stratus `aws.defense-evasion.cloudtrail-stop` creates its **own** trail for a few minutes | A second trail = additional copy, USD 2.00 / 100k management events → fractions of a cent | `stratus cleanup` immediately after each technique |
| Stratus techniques creating IAM users, S3 buckets, SSM parameters | Free / negligible | cleanup + `aws resourcegroupstaggingapi` check |
| Per-session IAM access keys | Free | Deleted at session end (§4.3) |

### 3.3 Costs that are possible in AWS but **blocked by design**

These are denied by the permission boundary `PfaLabBoundary` for every lab identity, or absent from the code:

| Service | Typical cost if misused | Why it can't happen here |
|---|---|---|
| EC2 instances, Elastic IPs | per hour | `ec2:RunInstances`, `StartInstances`, `AllocateAddress` denied |
| NAT Gateway | ≈ USD 0.045+/h + per GB | `ec2:CreateNatGateway` denied; no VPC |
| EKS / ECS / Lambda / RDS / Lightsail / SageMaker / Elastic Beanstalk | per hour / per request | denied |
| GuardDuty | billed after its trial | denied |
| Secrets Manager | USD 0.40 / secret / month | `CreateSecret` denied |
| KMS customer-managed keys | USD 1 / key / month | `kms:CreateKey` denied; SSE-S3 used instead |
| CloudTrail data events / Insights | per event | `PutEventSelectors` / `PutInsightSelectors` denied to lab identities; not configured |
| CloudWatch Logs ingestion, VPC Flow Logs | per GB | not created |
| Any other region | — | boundary denies all actions outside `eu-west-3` (except global IAM/STS/Budgets) |

> The bootstrap admin (used only to apply `envs/aws`) is **not** bounded. It is used only for `terraform apply`/`destroy`, with MFA, and deactivated immediately after.

### 3.4 Free plan specifics
- New accounts on the AWS Free plan receive up to USD 200 in credits. The plan lasts **6 months** or until the credits are used, and is not charged during that time.
- **Before the plan ends, run the full teardown (§4.4).** An account that is not upgraded is closed, and an upgrade would start normal billing.
- The account must never be upgraded to a paid plan without a new explicit decision in the decision log.

---

## 4. Teardown procedures

> Every `terraform destroy` below is run **by the student or with the student's explicit approval**, never automatically.

### 4.1 End of every lab session (local, no data loss)

```powershell
. .\scripts\Import-DotEnv.ps1
terraform -chdir=infra/terraform/envs/lab apply -var lab_mode=run   # removes NAT (no Internet egress)
Get-VM vm-* | Stop-VM                                               # or set vms[*].state = "Off"
```

Check that NetNat is gone (`Get-NetNat` shows no `pfa-lab-nat`) and that the VMs are Off.

### 4.2 Full local teardown

Order matters: Kubernetes objects disappear with the VM, but destroying them first keeps the states consistent.

```powershell
# elevated terminal (the host script needs it)
. .\scripts\Import-DotEnv.ps1
terraform -chdir=infra/terraform/envs/k8s-baseline destroy
terraform -chdir=infra/terraform/envs/lab destroy
```

Verify:
- `Get-VM vm-*` returns nothing.
- `Get-VMSwitch pfa-lab` returns nothing.
- `Get-NetNat` shows no `pfa-lab-nat`.
- `Get-NetFirewallRule -Group 'PFA Lab'` returns nothing.

Then remove the host preparation (only when the project is finished):

```powershell
Remove-Item -Recurse C:\pfa-lab      # base image, VM disks, seed disks, bootstrap logs
Remove-Item $env:USERPROFILE\.wslconfig   # only if mirrored WSL networking is no longer wanted; then: wsl --shutdown
```

### 4.3 End of every AWS session

1. `stratus cleanup --all`: removes Stratus-created resources.
2. Delete the per-session access keys of `/lab/` users:
   ```bash
   for u in wazuh-cloudtrail-reader soar-responder dev-bob; do
     for k in $(aws iam list-access-keys --user-name "$u" --query 'AccessKeyMetadata[].AccessKeyId' --output text); do
       aws iam delete-access-key --user-name "$u" --access-key-id "$k"; done; done
   ```
3. Check that no unexpected resources exist:
   `aws resourcegroupstaggingapi get-resources --region eu-west-3 --query 'ResourceTagMappingList[].ResourceARN'`
4. Billing console → **Bills** and **Free Tier / credits**: the current month must show USD 0 billed.
5. Deactivate the bootstrap admin's access key if it was used.

### 4.4 Full AWS teardown (end of the project, or before the Free plan expires)

```bash
# as the bootstrap admin, MFA session, AWS_PROFILE set
export TF_VAR_account_id=<lab account id>
terraform -chdir=infra/terraform/envs/aws destroy
```

The buckets use `force_destroy`, so logs and synthetic objects are deleted with them.

Verify:
- `aws cloudtrail describe-trails` shows no `pfa-lab-trail`.
- `aws s3 ls` shows no `pfa-lab-*` bucket.
- `aws iam list-users --path-prefix /lab/` returns an empty list.
- The tagging-API query returns nothing.
- The billing console shows no charges.

Then remove the bootstrap admin, keep root MFA, and close the account if it is no longer needed.

### 4.5 Verification checklist (copy into the meeting notes)

- [ ] `lab_mode = run`, NAT absent
- [ ] VMs stopped, or destroyed if the project is finished
- [ ] Stratus cleanup done, no `stratus-red-team-*` resources
- [ ] No IAM access keys on `/lab/` users
- [ ] Billing: USD 0 billed; budget e-mail received only if expected
- [ ] No `.tfstate`, `.env` or kubeconfig in Git (`python scripts/validate.py`)
