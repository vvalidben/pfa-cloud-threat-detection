output "switch_name" {
  description = "Switch name (read from the switch resource, so dependents wait for it)."
  value       = terraform_data.switch.output.switch_name
}

output "host_ip" {
  value = var.host_ip
}

output "internet_egress" {
  description = "true only in build mode (NetNat present)."
  value       = var.lab_mode == "build"
}
