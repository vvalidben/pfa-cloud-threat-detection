# Optional AWS track (DEC-001): control plane only. No VPC, no compute.
# Apply only after the explicit "go" and as the bootstrap admin with MFA
# (docs/cloud-infrastructure.md §6). End every session with the teardown
# procedure in docs/cloud-cost-and-teardown.md.

locals {
  # Names follow the module conventions; passing them as strings avoids a
  # dependency cycle between the trail (policy) and lab-data (logging target).
  trail_bucket        = "pfa-lab-trail-${var.account_id}"
  lab_data_bucket_arn = "arn:aws:s3:::pfa-lab-data-${var.account_id}"
}

module "guardrails" {
  source              = "../../modules/aws-account-guardrails"
  budget_limit_usd    = var.budget_limit_usd
  budget_alert_emails = var.budget_alert_emails
}

module "audit_trail" {
  source                        = "../../modules/aws-audit-trail"
  account_id                    = var.account_id
  region                        = var.region
  access_log_source_bucket_arns = [local.lab_data_bucket_arn]
  data_event_bucket_arns        = var.lab_data_s3_data_events ? [local.lab_data_bucket_arn] : []
}

module "lab_data" {
  source            = "../../modules/aws-lab-data"
  account_id        = var.account_id
  access_log_bucket = local.trail_bucket
  depends_on        = [module.audit_trail] # bucket policy must allow log delivery first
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
