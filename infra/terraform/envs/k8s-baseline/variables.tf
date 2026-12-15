variable "kubeconfig_path" {
  type    = string
  default = "~/.kube/pfa-lab.kubeconfig"
}

variable "kube_context" {
  type    = string
  default = "default"
}

variable "deliberate_weaknesses" {
  description = "true = lab as designed (V-03, V-04 active). false = hardened comparison baseline."
  type        = bool
  default     = true
}

variable "lab_cidr" {
  type    = string
  default = "10.10.10.0/24"
}

variable "node_ip" {
  description = "vm-k3s address (API server on 6443)."
  type        = string
  default     = "10.10.10.30"
}

variable "service_cidr" {
  description = "k3s service network; the 'kubernetes' service is its first address."
  type        = string
  default     = "10.43.0.0/16"
}

variable "labels" {
  description = "Common labels (Kubernetes 'tags')."
  type        = map(string)
  default = {
    "app.kubernetes.io/part-of"    = "pfa-cloud-threat-detection"
    "app.kubernetes.io/managed-by" = "terraform"
    "pfa.lab/environment"          = "lab"
    "pfa.lab/data-classification"  = "synthetic"
  }
}
