variable "name" {
  description = "VM name (also the hostname)."
  type        = string
  validation {
    condition     = can(regex("^vm-[a-z0-9-]{2,20}$", var.name))
    error_message = "name must look like vm-<role> (lowercase, digits, dashes)."
  }
}

variable "ip_address" {
  description = "Static IPv4 address on the lab switch."
  type        = string
  validation {
    condition     = can(cidrhost("${var.ip_address}/32", 0))
    error_message = "ip_address must be a valid IPv4 address."
  }
}

variable "lab_cidr" {
  description = "Lab subnet, e.g. 10.10.10.0/24."
  type        = string
}

variable "gateway_ip" {
  description = "Default gateway (the host vEthernet address)."
  type        = string
}

variable "dns_servers" {
  description = "DNS resolvers (only reachable in build mode)."
  type        = list(string)
}

variable "switch_name" {
  description = "Hyper-V switch to attach to."
  type        = string
}

variable "base_image_path" {
  description = "Windows path of the prepared Ubuntu base VHDX (parent of the differencing disk)."
  type        = string
}

variable "vm_root_path" {
  description = "Windows directory under which a per-VM folder is created."
  type        = string
}

variable "cpu_count" {
  type    = number
  default = 1
  validation {
    condition     = var.cpu_count >= 1 && var.cpu_count <= 4
    error_message = "cpu_count must be between 1 and 4 on this host."
  }
}

variable "memory_mb" {
  description = "Dynamic memory in MB: startup, minimum and maximum."
  type = object({
    startup = number
    minimum = number
    maximum = number
  })
  validation {
    condition     = var.memory_mb.minimum <= var.memory_mb.startup && var.memory_mb.startup <= var.memory_mb.maximum && var.memory_mb.maximum <= 4096
    error_message = "memory_mb must satisfy minimum <= startup <= maximum <= 4096."
  }
}

variable "state" {
  description = "Desired power state."
  type        = string
  default     = "Running"
  validation {
    condition     = contains(["Running", "Off"], var.state)
    error_message = "state must be Running or Off."
  }
}

variable "admin_user" {
  description = "Key-only administrative account created by cloud-init."
  type        = string
  default     = "ops"
}

variable "admin_ssh_public_key" {
  description = "OpenSSH public key for the admin account (public: not a secret)."
  type        = string
  validation {
    condition     = can(regex("^(ssh-ed25519|ecdsa-sha2-nistp256|ssh-rsa) [A-Za-z0-9+/=]+", var.admin_ssh_public_key))
    error_message = "admin_ssh_public_key must be an OpenSSH public key."
  }
}

variable "probe_ssh_public_key" {
  description = "Public key of the low-privilege logging probe user 'pfa-probe' (no sudo). null = user not created."
  type        = string
  default     = null
}

variable "ingress_rules" {
  description = "Guest firewall (ufw) allow rules: the VM's security group. Everything else inbound is denied."
  type = list(object({
    port     = number
    protocol = string
    source   = string
    comment  = string
  }))
  default = []
  validation {
    condition     = alltrue([for r in var.ingress_rules : contains(["tcp", "udp"], r.protocol) && r.port > 0 && r.port < 65536 && can(cidrhost(strcontains(r.source, "/") ? r.source : "${r.source}/32", 0))])
    error_message = "Each rule needs protocol tcp|udp, a valid port and a source IP or CIDR."
  }
}

variable "host_egress_tcp_ports" {
  description = "TCP ports the guest may open towards the host (e.g. Wazuh 1514/1515). All other traffic to the host is denied."
  type        = list(number)
  default     = []
}

variable "port_mirroring" {
  description = "Hyper-V port mirroring mode: None, Source or Destination (Suricata sensor)."
  type        = string
  default     = "None"
  validation {
    condition     = contains(["None", "Source", "Destination"], var.port_mirroring)
    error_message = "port_mirroring must be None, Source or Destination."
  }
}

variable "tags" {
  description = "Tags stored in the VM notes and in /etc/pfa/tags.json."
  type        = map(string)
  default     = {}
}
