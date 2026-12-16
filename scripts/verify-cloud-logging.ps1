<#
.SYNOPSIS
  Windows wrapper: load .env into this session and run scripts/verify-cloud-logging.py
  with the project's virtual environment. All arguments are passed through.
.EXAMPLE
  .\scripts\verify-cloud-logging.ps1 --target local
  .\scripts\verify-cloud-logging.ps1 --target aws --aws-admin-profile pfa-admin --aws-probe-profile pfa-probe
#>
$root = Split-Path -Parent $PSScriptRoot
if (Test-Path (Join-Path $root '.env')) { . (Join-Path $PSScriptRoot 'Import-DotEnv.ps1') | Out-Null }
$python = Join-Path $root '.venv\Scripts\python.exe'
if (-not (Test-Path $python)) { $python = 'python' }
& $python (Join-Path $PSScriptRoot 'verify-cloud-logging.py') @args
exit $LASTEXITCODE
