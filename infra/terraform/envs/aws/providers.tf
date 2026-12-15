# Credentials come ONLY from the environment / AWS CLI profile (AWS_PROFILE with
# short-lived SSO or assume-role sessions). Never put keys in code or tfvars.
provider "aws" {
  region = var.region

  # Safety lock: refuse to operate on any account other than the lab account.
  allowed_account_ids = var.offline_plan ? null : [var.account_id]

  # offline_plan = true lets 'terraform plan' run with NO AWS account and no
  # network calls (used for review before the AWS track is approved).
  skip_credentials_validation = var.offline_plan
  skip_requesting_account_id  = var.offline_plan
  skip_metadata_api_check     = var.offline_plan

  default_tags {
    tags = var.tags
  }
}
