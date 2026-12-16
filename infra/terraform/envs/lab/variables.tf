variable "lab_mode" {
  description = "build = NAT to the Internet (package installs); run = no egress (tests, demos). Default run."
  type        = string
  default     = "run"
  validation {
    condition     = contains(["build", "run"], var.lab_mode)
    error_message = "lab_mode must be build or run."
  }
}

variable "switch_name" {
  type    = string
  default = "pfa-lab"
}

variable "lab_cidr" {
  description = "Lab subnet (private by default; RFC 1918 enforced by the network module)."
  type        = string
  default     = "10.10.10.0/24"
}

variable "host_ip" {
  description = "Host address on the lab switch (gateway, platform ports)."
  type        = string
  default     = "10.10.10.1"
  validation {
    condition     = cidrhost(var.lab_cidr, 1) == var.host_ip
    error_message = "host_ip must be the first usable address of lab_cidr."
  }
}

variable "dns_servers" {
  description = "Resolvers for the VMs (only reachable in build mode)."
  type        = list(string)
  default     = ["1.1.1.1", "9.9.9.9"]
}

variable "base_image_path" {
  description = "Base VHDX produced by infra/host/prepare-base-image.sh."
  type        = string
  default     = "C:\\pfa-lab\\images\\ubuntu-24.04-20261017-base.vhdx"
}

variable "vm_root_path" {
  type    = string
  default = "C:\\pfa-lab\\vms"
}

variable "admin_ssh_public_key" {
  description = "Public key of the operators (TF_VAR_admin_ssh_public_key). Leave null to read admin_ssh_public_key_path."
  type        = string
  default     = null
}

variable "admin_ssh_public_key_path" {
  type    = string
  default = "~/.ssh/pfa_lab_ed25519.pub"
}

variable "probe_ssh_public_key_path" {
  description = "Public key of the low-privilege 'pfa-probe' user used by scripts/verify-cloud-logging.py. Missing file = no probe user."
  type        = string
  default     = "~/.ssh/pfa_lab_probe_ed25519.pub"
}

variable "enable_port_mirroring" {
  description = "Mirror bastion and k3s traffic to vm-web for Suricata (mitigates architecture limitation AL-06)."
  type        = bool
  default     = true
}

variable "vms" {
  description = "Lab VMs (architecture §3.1 / §4.2). ingress = guest firewall allow rules (security group)."
  type = map(object({
    ip                    = string
    role                  = string
    cpu                   = number
    memory_mb             = object({ startup = number, minimum = number, maximum = number })
    state                 = string
    mirroring             = string
    host_egress_tcp_ports = list(number)
    ingress = list(object({
      port     = number
      protocol = string
      source   = string
      comment  = string
    }))
  }))
  default = {
    vm-bastion = {
      ip                    = "10.10.10.10", role = "bastion", cpu = 1, state = "Running", mirroring = "Source"
      memory_mb             = { startup = 768, minimum = 512, maximum = 1024 }
      host_egress_tcp_ports = [1514, 1515]
      ingress = [
        { port = 22, protocol = "tcp", source = "10.10.10.0/24", comment = "ssh entry point: attack surface V-01" },
      ]
    }
    vm-web = {
      ip                    = "10.10.10.20", role = "web-sensor", cpu = 1, state = "Running", mirroring = "Destination"
      memory_mb             = { startup = 1024, minimum = 512, maximum = 1536 }
      host_egress_tcp_ports = [1514, 1515]
      ingress = [
        { port = 22, protocol = "tcp", source = "10.10.10.1", comment = "admin ssh from host only" },
        { port = 80, protocol = "tcp", source = "10.10.10.0/24", comment = "legacy web site" },
      ]
    }
    vm-k3s = {
      ip                    = "10.10.10.30", role = "k3s-node", cpu = 2, state = "Running", mirroring = "Source"
      memory_mb             = { startup = 2560, minimum = 2048, maximum = 3072 }
      host_egress_tcp_ports = [1514, 1515]
      ingress = [
        { port = 22, protocol = "tcp", source = "10.10.10.1", comment = "admin ssh from host only" },
        { port = 6443, protocol = "tcp", source = "10.10.10.0/24", comment = "k8s api exposed to lab (F5, F10)" },
        { port = 30900, protocol = "tcp", source = "10.10.10.0/24", comment = "minio s3 api nodeport" },
        { port = 30432, protocol = "tcp", source = "10.10.10.0/24", comment = "postgresql nodeport V-07" },
      ]
    }
    vm-attacker = {
      ip                    = "10.10.10.66", role = "attacker", cpu = 1, state = "Off", mirroring = "None"
      memory_mb             = { startup = 768, minimum = 512, maximum = 1024 }
      host_egress_tcp_ports = []
      ingress = [
        { port = 22, protocol = "tcp", source = "10.10.10.1", comment = "admin ssh from host only" },
      ]
    }
  }

  validation {
    condition     = alltrue([for v in values(var.vms) : cidrhost(var.lab_cidr, tonumber(split(".", v.ip)[3])) == v.ip])
    error_message = "Every VM ip must be inside lab_cidr."
  }
  validation {
    condition     = !anytrue([for v in values(var.vms) : v.ip == var.host_ip])
    error_message = "No VM may use the host address."
  }
  validation {
    condition     = length(distinct([for v in values(var.vms) : v.ip])) == length(var.vms)
    error_message = "VM ip addresses must be unique."
  }
  validation {
    condition     = length([for v in values(var.vms) : v if v.role == "attacker"]) <= 1
    error_message = "At most one attacker VM."
  }
}

variable "tags" {
  description = "Common tags (VM notes, /etc/pfa/tags.json, switch notes)."
  type        = map(string)
  default = {
    project             = "pfa-cloud-threat-detection"
    environment         = "lab"
    owner               = "binome-pfa"
    managed_by          = "terraform"
    data_classification = "synthetic"
    cost_center         = "zero-budget"
  }
}

variable "wsl_mirrored_platform" {
  description = "Wazuh runs in Docker Desktop on WSL2 in mirrored networking mode (Sprint 5): add the scoped Hyper-V firewall rule for the WSL VM (flow F1)."
  type        = bool
  default     = true
}
