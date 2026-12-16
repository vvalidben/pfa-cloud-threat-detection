terraform {
  required_version = ">= 1.17.0, < 2.0.0"

  # VMs are created by local, elevated Hyper-V PowerShell (infra/host/Set-LabVm.ps1)
  # through terraform_data (DEC-015); only the seed files need a provider.
  required_providers {
    local = {
      source  = "hashicorp/local"
      version = "~> 2.9.1"
    }
  }
}
