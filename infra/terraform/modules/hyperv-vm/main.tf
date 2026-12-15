locals {
  last_octet = tonumber(split(".", var.ip_address)[3])
  # Deterministic Hyper-V MAC (vendor prefix 00:15:5D) so cloud-init can match the NIC.
  mac_hex      = format("00155D0A0A%02X", local.last_octet)
  mac_netplan  = lower(join(":", regexall("..", local.mac_hex)))
  prefix       = split("/", var.lab_cidr)[1]
  vm_dir       = "${var.vm_root_path}\\${var.name}"
  disk_path    = "${local.vm_dir}\\os.vhdx"
  seed_iso     = "${local.vm_dir}\\seed.iso"
  seed_zip_win = "${local.vm_dir}\\seed.zip"
  tags         = merge(var.tags, { name = var.name, ip = var.ip_address })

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
    users = [{
      name                = var.admin_user
      gecos               = "PFA lab operator (key-only)"
      groups              = ["sudo"]
      shell               = "/bin/bash"
      lock_passwd         = true
      sudo                = "ALL=(ALL) NOPASSWD:ALL"
      ssh_authorized_keys = [var.admin_ssh_public_key]
    }]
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

# Seed files for the cloud-init NoCloud datasource, zipped locally at apply time.
resource "archive_file" "seed" {
  type        = "zip"
  output_path = "${path.root}/.build/${var.name}-seed.zip"

  source {
    filename = "user-data"
    content  = local.user_data
  }
  source {
    filename = "meta-data"
    content  = local.meta_data
  }
  source {
    filename = "network-config"
    content  = local.network_cfg
  }
}

# ISO with volume label CIDATA, attached as a DVD: cloud-init reads it at first boot.
resource "hyperv_iso_image" "seed" {
  volume_name               = "CIDATA"
  source_zip_file_path      = archive_file.seed.output_path
  source_zip_file_path_hash = archive_file.seed.output_sha256
  destination_zip_file_path = local.seed_zip_win
  destination_iso_file_path = local.seed_iso
  iso_media_type            = "cdrom"
  iso_file_system_type      = "iso9660|joliet"
}

# Differencing disk on top of the shared, verified base image.
resource "hyperv_vhd" "os" {
  path        = local.disk_path
  parent_path = var.base_image_path
}

resource "hyperv_machine_instance" "vm" {
  name                   = var.name
  generation             = 2
  processor_count        = var.cpu_count
  dynamic_memory         = true
  memory_startup_bytes   = var.memory_mb.startup * 1024 * 1024
  memory_minimum_bytes   = var.memory_mb.minimum * 1024 * 1024
  memory_maximum_bytes   = var.memory_mb.maximum * 1024 * 1024
  automatic_start_action = "Nothing"
  automatic_stop_action  = "ShutDown"
  checkpoint_type        = "Production"
  state                  = var.state
  notes                  = jsonencode(local.tags)

  vm_firmware {
    enable_secure_boot   = "On"
    secure_boot_template = "MicrosoftUEFICertificateAuthority"
    boot_order {
      boot_type           = "HardDiskDrive"
      controller_number   = 0
      controller_location = 0
    }
  }

  vm_processor {
    expose_virtualization_extensions = false
  }

  network_adaptors {
    name                 = "lab0"
    switch_name          = var.switch_name
    dynamic_mac_address  = false
    static_mac_address   = local.mac_hex
    mac_address_spoofing = "Off"
    dhcp_guard           = "On"
    router_guard         = "On"
    port_mirroring       = var.port_mirroring
    wait_for_ips         = false
  }

  hard_disk_drives {
    controller_type     = "Scsi"
    controller_number   = 0
    controller_location = 0
    path                = hyperv_vhd.os.path
  }

  dvd_drives {
    controller_number   = 0
    controller_location = 1
    path                = hyperv_iso_image.seed.destination_iso_file_path
  }
}
