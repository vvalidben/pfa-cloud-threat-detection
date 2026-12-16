locals {
  host_script = abspath("${path.module}/../../../host/Set-LabHostNetwork.ps1")
  ps          = ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command"]
}

# Internal Hyper-V switch = the lab "VPC". Replaced only if its NAME changes, so
# toggling NAT/firewall settings never removes the switch under running VMs.
resource "terraform_data" "switch" {
  input = {
    script      = local.host_script
    switch_name = var.switch_name
    notes_b64   = base64encode(jsonencode(var.tags))
  }
  triggers_replace = [var.switch_name]

  provisioner "local-exec" {
    interpreter = local.ps
    command     = "& '${self.input.script}' -Action Switch -SwitchName '${self.input.switch_name}' -Notes ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${self.input.notes_b64}')))"
  }

  provisioner "local-exec" {
    when        = destroy
    interpreter = ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command"]
    command     = "& '${self.input.script}' -Action RemoveSwitch -SwitchName '${self.input.switch_name}'"
  }
}

locals {
  host_config = {
    script           = local.host_script
    switch_name      = terraform_data.switch.output.switch_name
    host_ip          = var.host_ip
    prefix_length    = split("/", var.lab_cidr)[1]
    lab_cidr         = var.lab_cidr
    nat_enabled      = var.lab_mode == "build"
    agent_source_ips = join(",", var.agent_source_ips)
    agent_ports      = join(",", var.agent_ports)
    blocked_ips      = join(",", var.blocked_source_ips)
    wsl_mirrored     = var.wsl_mirrored_platform
  }
}

# Host IP of the lab vNIC, NetNat (build mode only) and Windows Defender Firewall
# rules. Re-applied when any of these settings change.
resource "terraform_data" "host_network" {
  input            = local.host_config
  triggers_replace = local.host_config

  provisioner "local-exec" {
    interpreter = local.ps
    command     = <<-EOT
      & '${self.input.script}' -Action Apply -SwitchName '${self.input.switch_name}' -HostIp '${self.input.host_ip}' `
        -PrefixLength ${self.input.prefix_length} -LabCidr '${self.input.lab_cidr}' -NatEnabled:${self.input.nat_enabled ? "$true" : "$false"} `
        -AgentSourceIps '${self.input.agent_source_ips}' -AgentPorts '${self.input.agent_ports}' -BlockedIps '${self.input.blocked_ips}' `
        -WslMirrored:${self.input.wsl_mirrored ? "$true" : "$false"}
    EOT
  }

  provisioner "local-exec" {
    when        = destroy
    interpreter = ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command"]
    command     = "& '${self.input.script}' -Action Remove -SwitchName '${self.input.switch_name}' -LabCidr '${self.input.lab_cidr}'"
  }
}
