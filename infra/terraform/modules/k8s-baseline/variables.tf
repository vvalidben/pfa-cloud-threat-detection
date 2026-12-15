variable "deliberate_weaknesses" {
  description = "Create the deliberate weaknesses V-03 (over-privileged ci-runner) and V-04 (PSA privileged in ns ci). false = hardened baseline."
  type        = bool
  default     = true
}

variable "lab_cidr" {
  description = "Lab subnet allowed to reach the exposed NodePorts (MinIO, PostgreSQL)."
  type        = string
}

variable "api_server_endpoints" {
  description = "API server addresses reachable from ns ci (node IP:6443 and the kubernetes service IP:443)."
  type = list(object({
    cidr = string
    port = number
  }))
}

variable "containment_namespaces" {
  description = "Namespaces where the SOAR identity may contain workloads (architecture §8.2 allow-list)."
  type        = list(string)
  default     = ["shop", "ci"]
}

variable "labels" {
  description = "Common labels (tags) added to every object."
  type        = map(string)
  default     = {}
}
