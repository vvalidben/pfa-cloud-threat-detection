variable "account_id" {
  description = "Lab AWS account id (TF_VAR_account_id from AWS_LAB_ACCOUNT_ID in .env; never committed)."
  type        = string
  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "account_id must be a 12-digit AWS account id."
  }
}

variable "region" {
  type    = string
  default = "eu-west-3"
}

variable "offline_plan" {
  description = "Plan without contacting AWS (review only). Must be false for apply."
  type        = bool
  default     = false
}

variable "operator_names" {
  description = "One IAM user per binôme partner."
  type        = list(string)
  default     = ["operator-a", "operator-b"]
}

variable "budget_limit_usd" {
  type    = string
  default = "1"
}

variable "budget_alert_emails" {
  description = "Budget alert recipients (TF_VAR_budget_alert_emails='[\"...\"]'; never committed)."
  type        = list(string)
  default     = []
}

variable "deliberate_weaknesses" {
  type    = bool
  default = true
}

variable "tags" {
  type = map(string)
  default = {
    project             = "pfa-cloud-threat-detection"
    environment         = "lab"
    owner               = "binome-pfa"
    managed_by          = "terraform"
    data_classification = "synthetic"
    cost_center         = "zero-budget"
    track               = "optional-aws"
  }
}
