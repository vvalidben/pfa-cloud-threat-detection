terraform {
  required_version = ">= 1.17.0, < 2.0.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.74.0"
    }
  }
}

variable "budget_limit_usd" {
  type    = string
  default = "1"
}

variable "budget_alert_emails" {
  description = "Recipients of budget alerts (from TF_VAR_budget_alert_emails; never committed)."
  type        = list(string)
  default     = []
}

# Private by default for the whole account: no bucket can become public,
# even through a misconfiguration (attack attempts are still logged: DET-A4).
resource "aws_s3_account_public_access_block" "account" {
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_iam_account_password_policy" "strict" {
  minimum_password_length        = 16
  require_lowercase_characters   = true
  require_uppercase_characters   = true
  require_numbers                = true
  require_symbols                = true
  allow_users_to_change_password = true
  password_reuse_prevention      = 24
  max_password_age               = 90
}

# Cost tripwire (SC-03). Plain cost budgets with e-mail notifications are free.
resource "aws_budgets_budget" "monthly" {
  name         = "pfa-lab-monthly-usd-${var.budget_limit_usd}"
  budget_type  = "COST"
  limit_amount = var.budget_limit_usd
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  dynamic "notification" {
    for_each = length(var.budget_alert_emails) > 0 ? [
      { type = "ACTUAL", threshold = 1 },
      { type = "ACTUAL", threshold = 100 },
      { type = "FORECASTED", threshold = 100 },
    ] : []
    content {
      comparison_operator        = "GREATER_THAN"
      threshold                  = notification.value.threshold
      threshold_type             = "PERCENTAGE"
      notification_type          = notification.value.type
      subscriber_email_addresses = var.budget_alert_emails
    }
  }
}

output "budget_name" {
  value = aws_budgets_budget.monthly.name
}
