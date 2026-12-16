terraform {
  required_version = ">= 1.17.0, < 2.0.0"

  required_providers {
    local = {
      source  = "hashicorp/local"
      version = "~> 2.9.1"
    }
  }

  # Local state only (git-ignored). It contains no secrets: no passwords are
  # generated here and the admin/probe SSH keys are public keys.
}
