# Optional AWS track (DEC-001): control plane only. No VPC, no compute.
# Apply only after the explicit "go" and as the bootstrap admin with MFA
# (docs/cloud-infrastructure.md §6). End every session with the teardown
# procedure in docs/cloud-cost-and-teardown.md.

module "guardrails" {
  source              = "../../modules/aws-account-guardrails"
  budget_limit_usd    = var.budget_limit_usd
  budget_alert_emails = var.budget_alert_emails
}

module "audit_trail" {
  source     = "../../modules/aws-audit-trail"
  account_id = var.account_id
  region     = var.region
}

module "lab_data" {
  source     = "../../modules/aws-lab-data"
  account_id = var.account_id
}

module "iam" {
  source                = "../../modules/aws-iam-baseline"
  account_id            = var.account_id
  region                = var.region
  operator_names        = var.operator_names
  trail_arn             = module.audit_trail.trail_arn
  trail_bucket_arn      = module.audit_trail.bucket_arn
  lab_data_bucket_arn   = module.lab_data.bucket_arn
  deliberate_weaknesses = var.deliberate_weaknesses
}
