output "namespaces" {
  description = "Namespace → Pod Security Admission level."
  value       = { for k, v in local.namespaces : k => v.psa }
}

output "service_accounts" {
  value = {
    shop_api       = "shop/shop-api"
    ci_runner      = "ci/ci-runner"
    soar_responder = "soar/soar-responder"
    cspm_reader    = "security/cspm-reader"
    logging_probe  = "security/logging-probe"
  }
}

output "deliberate_weaknesses" {
  description = "Which deliberate weaknesses are active."
  value = {
    "V-03 ci-runner over-privileged" = var.deliberate_weaknesses
    "V-04 ns ci PSA privileged"      = var.deliberate_weaknesses
  }
}
