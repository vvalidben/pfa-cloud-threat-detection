output "namespaces" {
  value = module.baseline.namespaces
}

output "service_accounts" {
  value = module.baseline.service_accounts
}

output "deliberate_weaknesses" {
  value = module.baseline.deliberate_weaknesses
}

output "soar_token_command" {
  description = "Issue a short-lived token for n8n (never stored in Git)."
  value       = "kubectl --kubeconfig ${var.kubeconfig_path} -n soar create token soar-responder --duration=24h"
}
