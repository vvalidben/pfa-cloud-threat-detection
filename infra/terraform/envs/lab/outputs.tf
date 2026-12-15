output "lab_mode" {
  description = "build (Internet egress via NAT) or run (no egress)."
  value       = var.lab_mode
}

output "internet_egress" {
  value = module.network.internet_egress
}

output "switch_name" {
  value = module.network.switch_name
}

output "host_ip" {
  value = var.host_ip
}

output "vms" {
  description = "Name → ip, mac, desired state."
  value = { for k, m in module.vm : k => {
    ip    = m.ip_address
    mac   = m.mac_address
    state = m.state
  } }
}

output "ssh_commands" {
  description = "Key-only admin access (from Windows or WSL)."
  value       = { for k, m in module.vm : k => "ssh -i ~/.ssh/pfa_lab_ed25519 ops@${m.ip_address}" }
}

output "security_groups" {
  description = "Effective guest-firewall allow rules per VM (everything else inbound denied)."
  value       = { for k, m in module.vm : k => [for r in m.ingress_rules : "${r.protocol}/${r.port} from ${r.source} (${r.comment})"] }
}

output "ansible_inventory" {
  description = "terraform output -raw ansible_inventory > infra/ansible/inventory/local-hosts.yml"
  value = yamlencode({
    all = {
      vars = { ansible_user = "ops", ansible_ssh_private_key_file = "~/.ssh/pfa_lab_ed25519" }
      children = {
        for role in distinct([for v in values(var.vms) : v.role]) : replace(role, "-", "_") => {
          hosts = { for k, v in var.vms : k => { ansible_host = v.ip } if v.role == role }
        }
      }
    }
  })
}
