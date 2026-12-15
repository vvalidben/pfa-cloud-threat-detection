output "switch_name" {
  value = hyperv_network_switch.lab.name
}

output "host_ip" {
  value = var.host_ip
}

output "internet_egress" {
  description = "true only in build mode (NetNat present)."
  value       = var.lab_mode == "build"
}
