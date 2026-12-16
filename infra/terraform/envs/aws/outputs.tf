output "console_signin_url" {
  value = "https://${var.account_id}.signin.aws.amazon.com/console"
}

output "role_arns" {
  value = module.iam.role_arns
}

output "permission_boundary_arn" {
  value = module.iam.boundary_arn
}

output "lab_users" {
  value = module.iam.lab_users
}

output "cloudtrail" {
  value = {
    trail_arn           = module.audit_trail.trail_arn
    bucket              = module.audit_trail.bucket_name
    data_events_enabled = module.audit_trail.data_events_enabled
    access_logs_prefix  = "s3-access-logs/lab-data/"
  }
}

output "lab_data_bucket" {
  value = module.lab_data.bucket_name
}

output "budget" {
  value = module.guardrails.budget_name
}

output "assume_role_example" {
  description = "Short-lived admin session (MFA)."
  value       = "aws sts assume-role --role-arn ${module.iam.role_arns.lab_admin} --role-session-name pfa --serial-number <your-mfa-arn> --token-code <code> --duration-seconds 3600"
}
