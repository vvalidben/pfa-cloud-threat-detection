#Requires -Version 5.1
<#
.SYNOPSIS
  One-time host preparation so Terraform's Hyper-V provider can manage local VMs
  with least privilege. Run ONCE, elevated, before the first 'terraform apply'.

.DESCRIPTION
  - Creates local user 'pfa-hyperv' (password = HYPERV_PASSWORD from .env) that is
    a member of 'Hyper-V Administrators' (S-1-5-32-578) and 'Remote Management
    Users' (S-1-5-32-580) only. It is NOT a Windows administrator.
  - Creates C:\pfa-lab (images, vms, tmp) and grants that user Modify rights there.
  - Starts WinRM with a single HTTP listener bound to 127.0.0.1 (loopback only),
    Basic auth and unencrypted traffic disabled (NTLM/Negotiate encrypts the
    payload), and disables the inbound WinRM firewall rules: nothing is exposed
    on any network interface.

  -Remove reverts the listener and deletes the user (VM files are kept).
#>
[CmdletBinding()]
param(
  [string] $EnvFile = (Join-Path $PSScriptRoot '..\..\.env'),
  [string] $UserName = 'pfa-hyperv',
  [string] $LabRoot = 'C:\pfa-lab',
  [switch] $Remove
)
$ErrorActionPreference = 'Stop'

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'Run this script in an elevated (Administrator) PowerShell.'
}

function Get-LoopbackListener {
  Get-ChildItem WSMan:\localhost\Listener -ErrorAction SilentlyContinue |
    Where-Object { (Get-ChildItem $_.PSPath | Where-Object Name -eq 'Address').Value -eq 'IP:127.0.0.1' }
}

if ($Remove) {
  Get-LoopbackListener | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
  if (Get-LocalUser -Name $UserName -ErrorAction SilentlyContinue) { Remove-LocalUser -Name $UserName }
  Write-Output "Removed WinRM loopback listener and user '$UserName'. WinRM service left as is."
  return
}

# --- password from .env (never passed on the command line) -------------------------
$line = Get-Content -Path $EnvFile | Where-Object { $_ -match '^HYPERV_PASSWORD=' } | Select-Object -First 1
$plain = if ($line) { $line.Substring('HYPERV_PASSWORD='.Length) } else { '' }
if (-not $plain -or $plain -eq 'CHANGE_ME') { throw "HYPERV_PASSWORD missing in $EnvFile (run: python scripts/init_env.py)" }
$secure = ConvertTo-SecureString $plain -AsPlainText -Force
Remove-Variable plain, line

# --- least-privilege local account ----------------------------------------------
if (-not (Get-LocalUser -Name $UserName -ErrorAction SilentlyContinue)) {
  New-LocalUser -Name $UserName -Password $secure -PasswordNeverExpires -UserMayNotChangePassword `
    -AccountNeverExpires -Description 'PFA lab: Terraform Hyper-V provider (not an administrator)' | Out-Null
}
else {
  Set-LocalUser -Name $UserName -Password $secure
}
foreach ($sid in 'S-1-5-32-578', 'S-1-5-32-580') {
  $group = Get-LocalGroup -SID $sid
  if (-not (Get-LocalGroupMember -Group $group -Member $UserName -ErrorAction SilentlyContinue)) {
    Add-LocalGroupMember -Group $group -Member $UserName
  }
}

# --- lab folders ----------------------------------------------------------------------
foreach ($d in 'images', 'vms', 'tmp') { New-Item -ItemType Directory -Force -Path (Join-Path $LabRoot $d) | Out-Null }
& icacls.exe $LabRoot /grant "${env:COMPUTERNAME}\${UserName}:(OI)(CI)M" /T /Q | Out-Null

# --- WinRM on loopback only ------------------------------------------------------------
Set-Service -Name WinRM -StartupType Automatic
Start-Service -Name WinRM
Get-ChildItem WSMan:\localhost\Listener |
  Where-Object { (Get-ChildItem $_.PSPath | Where-Object Name -eq 'Address').Value -eq '*' } |
  Remove-Item -Recurse -Force
if (-not (Get-LoopbackListener)) {
  New-Item -Path WSMan:\localhost\Listener -Transport HTTP -Address 'IP:127.0.0.1' -Force | Out-Null
}
Set-Item -Path WSMan:\localhost\Service\AllowUnencrypted -Value $false
Set-Item -Path WSMan:\localhost\Service\Auth\Basic -Value $false
Get-NetFirewallRule -Name 'WINRM-HTTP-In-TCP*' -ErrorAction SilentlyContinue | Disable-NetFirewallRule

Write-Output "Ready: user '$UserName' (Hyper-V Administrators, Remote Management Users), WinRM on 127.0.0.1:5985 only, $LabRoot prepared."
