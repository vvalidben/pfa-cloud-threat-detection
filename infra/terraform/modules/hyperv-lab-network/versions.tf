terraform {
  required_version = ">= 1.17.0, < 2.0.0"

  required_providers {
    hyperv = {
      source  = "taliesins/hyperv"
      version = "1.2.1"
    }
  }
}
