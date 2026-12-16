locals {
  last_octet = tonumber(split(".", var.ip_address)[3])
  # Deterministic Hyper-V MAC (vendor prefix 00:15:5D) so cloud-init can match the NIC.
  mac_hex     = format("00155D0A0A%02X", local.last_octet)
  mac_netplan = lower(join(":", regexall("..", local.mac_hex)))
  prefix      = split("/", var.lab_cidr)[1]
  tags        = merge(var.tags, { name = var.name, ip = var.ip_address })

  # ---- guest firewall (security group) as explicit ufw commands -----------
  ufw_commands = concat(
    [
      ["ufw", "--force", "reset"],
      ["ufw", "default", "deny", "incoming"],
      ["ufw", "default", "allow", "outgoing"],
    ],
    [for r in var.ingress_rules : ["ufw", "allow", "proto", r.protocol, "from", r.source, "to", "any", "port", tostring(r.port), "comment", r.comment]],
    [for p in var.host_egress_tcp_ports : ["ufw", "allow", "out", "proto", "tcp", "to", var.gateway_ip, "port", tostring(p), "comment", "to host: platform port"]],
    [
      ["ufw", "deny", "out", "to", var.gateway_ip, "comment", "no other access to the host"],
      # Blocked connections are logged (kernel log prefix [UFW BLOCK]): LS-19.
      ["ufw", "logging", "low"],
      ["ufw", "--force", "enable"],
    ],
  )

  cloud_config = {
    hostname        = var.name
    fqdn            = "${var.name}.pfa.lab"
    timezone        = "Etc/UTC"
    ssh_pwauth      = false
    disable_root    = true
    package_update  = false
    package_upgrade = false
    ssh_deletekeys  = true
    ssh_genkeytypes = ["ed25519", "ecdsa"]
    users = concat([{
      name                = var.admin_user
      gecos               = "PFA lab operator (key-only)"
      groups              = ["sudo"]
      shell               = "/bin/bash"
      lock_passwd         = true
      sudo                = "ALL=(ALL) NOPASSWD:ALL"
      ssh_authorized_keys = [var.admin_ssh_public_key]
      }], var.probe_ssh_public_key == null ? [] : [{
      # Low-privilege test identity: generates benign events for
      # scripts/verify-cloud-logging.py. No sudo, no groups, key-only.
      name                = "pfa-probe"
      gecos               = "PFA logging probe (no privileges)"
      shell               = "/bin/bash"
      lock_passwd         = true
      ssh_authorized_keys = [var.probe_ssh_public_key]
    }])
    write_files = [
      {
        path        = "/etc/ssh/sshd_config.d/10-pfa-baseline.conf"
        permissions = "0644"
        content     = <<-EOT
          # Secure baseline from Terraform/cloud-init. Deliberate weaknesses (V-xx)
          # are applied later by the Ansible role 'weaknesses', never here.
          PermitRootLogin no
          PasswordAuthentication no
          KbdInteractiveAuthentication no
          X11Forwarding no
          MaxAuthTries 4
          LoginGraceTime 30
        EOT
      },
      {
        path        = "/etc/pfa/tags.json"
        permissions = "0644"
        content     = jsonencode(local.tags)
      },
    ]
    runcmd = concat(local.ufw_commands, [["systemctl", "restart", "ssh"]])
  }

  network_config = {
    version = 2
    ethernets = {
      lab0 = {
        match       = { macaddress = local.mac_netplan }
        set-name    = "lab0"
        addresses   = ["${var.ip_address}/${local.prefix}"]
        routes      = [{ to = "default", via = var.gateway_ip }]
        nameservers = { addresses = var.dns_servers }
      }
    }
  }

  user_data   = "#cloud-config\n${yamlencode(local.cloud_config)}"
  network_cfg = yamlencode(local.network_config)
  # instance-id changes when the configuration changes, so cloud-init re-applies it.
  meta_data = yamlencode({
    instance-id    = "${var.name}-${substr(sha256("${local.user_data}${local.network_cfg}"), 0, 12)}"
    local-hostname = var.name
  })
}

locals {
  vm_script = abspath("${path.module}/../../../host/Set-LabVm.ps1")
  seed_dir  = abspath("${path.root}/.build/${var.name}")
  seed_files = {
    "user-data"      = local.user_data
    "meta-data"      = local.meta_data
    "network-config" = local.network_cfg
  }
  seed_hash = sha256(join("", values(local.seed_files)))
  ps        = ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command"]
}

# cloud-init NoCloud seed files, written locally at apply time (git-ignored .build/).
# Set-LabVm.ps1 copies them onto a small FAT disk labelled CIDATA.
resource "local_file" "seed" {
  for_each        = local.seed_files
  filename        = "${local.seed_dir}/${each.key}"
  content         = each.value
  file_permission = "0644"
}

# The VM itself, created with native Hyper-V PowerShell in the elevated terminal
# that runs the apply (DEC-015). Any hardware or seed change REPLACES the VM:
# lab hosts are immutable and rebuilt from code.
resource "terraform_data" "vm" {
  input = {
    script    = local.vm_script
    name      = var.name
    vm_root   = var.vm_root_path
    base      = var.base_image_path
    switch    = var.switch_name
    mac       = local.mac_hex
    cpu       = var.cpu_count
    mem       = var.memory_mb
    seed_dir  = local.seed_dir
    seed_hash = local.seed_hash
  }
  triggers_replace = [
    var.name, var.vm_root_path, var.base_image_path, var.switch_name, local.mac_hex,
    var.cpu_count, var.memory_mb, local.seed_hash,
  ]
  depends_on = [local_file.seed]

  provisioner "local-exec" {
    interpreter = local.ps
    command     = <<-EOT
      & '${self.input.script}' -Action Apply -Name '${self.input.name}' -VmRoot '${self.input.vm_root}' `
        -BaseImage '${self.input.base}' -SwitchName '${self.input.switch}' -MacAddress '${self.input.mac}' `
        -Cpu ${self.input.cpu} -MemStartupMB ${self.input.mem.startup} -MemMinMB ${self.input.mem.minimum} -MemMaxMB ${self.input.mem.maximum} `
        -SeedDir '${self.input.seed_dir}'
    EOT
  }

  provisioner "local-exec" {
    when        = destroy
    interpreter = ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command"]
    command     = "& '${self.input.script}' -Action Remove -Name '${self.input.name}' -VmRoot '${self.input.vm_root}'"
  }
}

# Desired power state, port mirroring and tags: changing them never rebuilds the VM.
resource "terraform_data" "power" {
  input = {
    script    = local.vm_script
    name      = var.name
    vm_root   = var.vm_root_path
    state     = var.state
    mirroring = var.port_mirroring
    notes_b64 = base64encode(jsonencode(local.tags))
    vm_id     = terraform_data.vm.id # re-applied after any VM replacement
  }
  triggers_replace = [var.state, var.port_mirroring, jsonencode(local.tags), terraform_data.vm.id]

  provisioner "local-exec" {
    interpreter = local.ps
    command     = "& '${self.input.script}' -Action Power -Name '${self.input.name}' -VmRoot '${self.input.vm_root}' -State '${self.input.state}' -PortMirroring '${self.input.mirroring}' -NotesJson ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${self.input.notes_b64}')))"
  }
}
