terraform {
  required_version = ">= 1.17.0, < 2.0.0"

  required_providers {
    hyperv = {
      source  = "taliesins/hyperv"
      version = "1.2.1"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.8.1"
    }
  }

  # Local state only (git-ignored). It contains no long-lived secrets: no
  # passwords are generated here and the admin SSH key is public.
}
