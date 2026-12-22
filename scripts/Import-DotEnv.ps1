<#
.SYNOPSIS
  Load .env into the CURRENT PowerShell session (process scope only) for Terraform.

.DESCRIPTION
  Dot-source it:   . .\scripts\Import-DotEnv.ps1
  - Every KEY=VALUE becomes a process environment variable (AWS_PROFILE, TF_VAR_*...).
  - Derived Terraform inputs:
      AWS_LAB_ACCOUNT_ID      -> TF_VAR_account_id
      AWS_BUDGET_ALERT_EMAIL  -> TF_VAR_budget_alert_emails (JSON list)
  Nothing is written to disk or to the user/machine environment; closing the
  terminal forgets everything. Values are never printed.
#>
param([string] $Path = (Join-Path $PSScriptRoot '..\.env'))

if (-not (Test-Path $Path)) { throw "$Path not found: run 'python scripts/init_env.py' first." }

$count = 0
foreach ($line in Get-Content -Path $Path) {
  if ($line -match '^\s*#' -or $line -notmatch '^\s*([A-Za-z_][A-Za-z0-9_]*)=(.*)$') { continue }
  [Environment]::SetEnvironmentVariable($Matches[1], $Matches[2], 'Process')
  $count++
}
if ($env:AWS_LAB_ACCOUNT_ID) { $env:TF_VAR_account_id = $env:AWS_LAB_ACCOUNT_ID }
if ($env:AWS_BUDGET_ALERT_EMAIL) { $env:TF_VAR_budget_alert_emails = ConvertTo-Json @($env:AWS_BUDGET_ALERT_EMAIL) -Compress }
# envs/k8s-workloads secrets (sensitive Terraform variables)
$workloadVars = @{
  MINIO_ROOT_PASSWORD        = 'minio_root_password'
  MINIO_SHOP_API_SECRET_KEY  = 'minio_shop_api_secret_key'
  MINIO_SOAR_SECRET_KEY      = 'minio_soar_secret_key'
  POSTGRES_PASSWORD          = 'postgres_password'
  POSTGRES_SHOP_APP_PASSWORD = 'postgres_shop_app_password'
}
foreach ($key in $workloadVars.Keys) {
  $value = [Environment]::GetEnvironmentVariable($key, 'Process')
  if ($value) { [Environment]::SetEnvironmentVariable("TF_VAR_$($workloadVars[$key])", $value, 'Process') }
}
Write-Output "Loaded $count variables from .env into this session (values not shown)."
