variable "switch_name" {
  description = "Name of the internal Hyper-V switch (the lab 'VPC')."
  type        = string
  default     = "pfa-lab"
}

variable "lab_cidr" {
  description = "Lab subnet."
  type        = string
  validation {
    condition     = can(cidrhost(var.lab_cidr, 0)) && can(regex("^(10\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.|192\\.168\\.)", var.lab_cidr))
    error_message = "lab_cidr must be a valid RFC 1918 range (private by default)."
  }
}

variable "host_ip" {
  description = "Host address on the lab switch (gateway)."
  type        = string
}

variable "lab_mode" {
  description = "build = NAT to the Internet enabled (installs); run = no Internet egress (all tests and demos)."
  type        = string
  validation {
    condition     = contains(["build", "run"], var.lab_mode)
    error_message = "lab_mode must be build or run."
  }
}

variable "agent_source_ips" {
  description = "Lab VMs allowed to reach the platform ports on the host (Wazuh agents)."
  type        = list(string)
}

variable "agent_ports" {
  description = "Host TCP ports published for agents."
  type        = list(number)
  default     = [1514, 1515]
}

variable "blocked_source_ips" {
  description = "Sources explicitly blocked from reaching the host at all (attacker VM)."
  type        = list(string)
}

variable "wsl_mirrored_platform" {
  description = "The platform (Wazuh) runs in Docker Desktop on WSL2 with networkingMode=mirrored: also allow the agent ports, from the agent IPs only, through the WSL VM's Hyper-V firewall (default inbound: Block)."
  type        = bool
  default     = false
}

variable "tags" {
  type    = map(string)
  default = {}
}
