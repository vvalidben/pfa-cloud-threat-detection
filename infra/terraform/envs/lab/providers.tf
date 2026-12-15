# Hyper-V API over WinRM on the loopback interface. Every setting comes from the
# environment (loaded from .env), never from code:
#   HYPERV_HOST=127.0.0.1  HYPERV_PORT=5985  HYPERV_HTTPS=false  HYPERV_USE_NTLM=true
#   HYPERV_USER=pfa-hyperv HYPERV_PASSWORD=...  HYPERV_SCRIPT_PATH=C:/pfa-lab/tmp/terraform_%RAND%.cmd
# 'pfa-hyperv' is a member of Hyper-V Administrators only (infra/host/Enable-LocalWinRM.ps1).
provider "hyperv" {}
