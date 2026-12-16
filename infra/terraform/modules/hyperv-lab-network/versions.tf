terraform {
  # No provider: the switch, host IP, NAT and firewall are applied by local,
  # elevated PowerShell (infra/host/Set-LabHostNetwork.ps1) through terraform_data
  # (DEC-015: no remote management interface on the host).
  required_version = ">= 1.17.0, < 2.0.0"
}
