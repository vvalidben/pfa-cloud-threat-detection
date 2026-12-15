resource "hyperv_network_switch" "lab" {
  name                = var.switch_name
  switch_type         = "Internal"
  allow_management_os = true
  notes               = jsonencode(var.tags)
}

locals {
  host_script = abspath("${path.module}/../../../host/Set-LabHostNetwork.ps1")
  host_config = {
    script           = local.host_script
    switch_name      = hyperv_network_switch.lab.name
    host_ip          = var.host_ip
    prefix_length    = split("/", var.lab_cidr)[1]
    lab_cidr         = var.lab_cidr
    nat_enabled      = var.lab_mode == "build"
    agent_source_ips = join(",", var.agent_source_ips)
    agent_ports      = join(",", var.agent_ports)
    blocked_ips      = join(",", var.blocked_source_ips)
  }
}

# Host-side configuration that has no Terraform provider: IP of the host vNIC,
# NetNat (build mode only) and Windows Defender Firewall rules.
# Runs locally; requires an ELEVATED terminal at apply/destroy time.
resource "terraform_data" "host_network" {
  input            = local.host_config
  triggers_replace = local.host_config

  provisioner "local-exec" {
    interpreter = ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command"]
    command     = <<-EOT
      & '${self.input.script}' -Action Apply -SwitchName '${self.input.switch_name}' -HostIp '${self.input.host_ip}' `
        -PrefixLength ${self.input.prefix_length} -LabCidr '${self.input.lab_cidr}' -NatEnabled:${self.input.nat_enabled ? "$true" : "$false"} `
        -AgentSourceIps '${self.input.agent_source_ips}' -AgentPorts '${self.input.agent_ports}' -BlockedIps '${self.input.blocked_ips}'
    EOT
  }

  provisioner "local-exec" {
    when        = destroy
    interpreter = ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command"]
    command     = "& '${self.input.script}' -Action Remove -SwitchName '${self.input.switch_name}' -LabCidr '${self.input.lab_cidr}'"
  }
}
