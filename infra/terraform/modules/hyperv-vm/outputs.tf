output "name" {
  value = hyperv_machine_instance.vm.name
}

output "ip_address" {
  value = var.ip_address
}

output "mac_address" {
  value = local.mac_netplan
}

output "state" {
  value = var.state
}

output "ingress_rules" {
  description = "Effective guest firewall allow rules."
  value       = var.ingress_rules
}
