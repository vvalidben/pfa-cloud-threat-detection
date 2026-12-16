locals {
  admin_ssh_public_key = trimspace(coalesce(var.admin_ssh_public_key, try(file(pathexpand(var.admin_ssh_public_key_path)), "MISSING")))
  probe_ssh_public_key = try(trimspace(file(pathexpand(var.probe_ssh_public_key_path))), null)

  # VMs that run a Wazuh agent may reach the platform ports on the host;
  # the attacker is explicitly blocked from the host.
  agent_ips    = sort([for v in values(var.vms) : v.ip if length(v.host_egress_tcp_ports) > 0])
  attacker_ips = sort([for v in values(var.vms) : v.ip if v.role == "attacker"])
}

module "network" {
  source = "../../modules/hyperv-lab-network"

  switch_name           = var.switch_name
  lab_cidr              = var.lab_cidr
  host_ip               = var.host_ip
  lab_mode              = var.lab_mode
  agent_source_ips      = local.agent_ips
  blocked_source_ips    = local.attacker_ips
  wsl_mirrored_platform = var.wsl_mirrored_platform
  tags                  = merge(var.tags, { component = "lab-network", zone = "z1" })
}

module "vm" {
  source   = "../../modules/hyperv-vm"
  for_each = var.vms

  name                  = each.key
  ip_address            = each.value.ip
  lab_cidr              = var.lab_cidr
  gateway_ip            = var.host_ip
  dns_servers           = var.dns_servers
  switch_name           = module.network.switch_name
  base_image_path       = var.base_image_path
  vm_root_path          = var.vm_root_path
  cpu_count             = each.value.cpu
  memory_mb             = each.value.memory_mb
  state                 = each.value.state
  admin_ssh_public_key  = local.admin_ssh_public_key
  probe_ssh_public_key  = each.value.role == "attacker" ? null : local.probe_ssh_public_key
  ingress_rules         = each.value.ingress
  host_egress_tcp_ports = each.value.host_egress_tcp_ports
  port_mirroring        = var.enable_port_mirroring ? each.value.mirroring : "None"
  tags = merge(var.tags, {
    component = each.value.role
    zone      = each.value.role == "attacker" ? "z4" : "z1"
  })
}

check "admin_key_present" {
  assert {
    condition     = local.admin_ssh_public_key != "MISSING"
    error_message = "No admin SSH public key: set TF_VAR_admin_ssh_public_key or create ${var.admin_ssh_public_key_path} (ssh-keygen -t ed25519 -f ~/.ssh/pfa_lab_ed25519)."
  }
}
