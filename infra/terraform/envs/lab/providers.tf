# No remote provider and no management interface (DEC-015): the Hyper-V switch,
# VMs, host IP, NAT and firewall are created by native PowerShell scripts in
# infra/host/, run by terraform_data local-exec.
#
# => run `terraform apply` / `destroy` for this root from an ELEVATED terminal
#    (infra/host/Bootstrap-Lab.ps1 does it for you). `plan` needs no elevation.
