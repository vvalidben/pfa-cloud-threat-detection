terraform {
  required_version = ">= 1.17.0, < 2.0.0"

  required_providers {
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "~> 3.6.0"
    }
    helm = {
      source  = "hashicorp/helm"
      version = "~> 3.3.0" # 3.3.0 released 2026-09-02
    }
  }
}
