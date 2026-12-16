#Requires -Version 5.1
<#
.SYNOPSIS
  One-shot, unattended host bootstrap for the PFA lab:
    1. enable the Hyper-V role (restart if Windows needs it)
    2. remove the legacy WinRM setup of the first attempt, if present (DEC-015):
       loopback listener + certificate, local user pfa-hyperv, its folder ACE
    3. terraform apply infra/terraform/envs/lab (lab_mode=build) from a saved plan

.DESCRIPTION
  - Asks for elevation once (UAC: cannot and must not be bypassed).
  - If a restart is needed after step 1, registers a ONE-TIME logon task
    'PFA-Lab-Bootstrap' (highest privileges, current user only) that resumes at
    step 2, schedules the restart with a warning (cancel with: shutdown /a), and
    the task deletes itself when the run ends, whatever the outcome.
  - Everything is logged to C:\pfa-lab\logs\bootstrap-<UTC>.log; final status in
    C:\pfa-lab\logs\bootstrap-status.json. No secret values are printed.

.PARAMETER Continue
  Internal: resume after the restart (used by the scheduled task).
#>
[CmdletBinding()]
param(
  [switch] $Continue,
  [int] $RestartDelaySeconds = 300
)
$ErrorActionPreference = 'Stop'
$TaskName = 'PFA-Lab-Bootstrap'
$Repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$LabEnv = Join-Path $Repo 'infra\terraform\envs\lab'
$LogDir = 'C:\pfa-lab\logs'
$StatusFile = Join-Path $LogDir 'bootstrap-status.json'

# --- elevate once (UAC prompt) --------------------------------------------------------------
$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
  if ($Continue) { $argList += '-Continue' }
  Start-Process -FilePath powershell.exe -Verb RunAs -ArgumentList $argList
  return
}

New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
$stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
Start-Transcript -Path (Join-Path $LogDir "bootstrap-$stamp.log") -Append | Out-Null

function Write-Status([string] $Step, [string] $Result, [string] $Detail = '') {
  [ordered]@{ time_utc = (Get-Date).ToUniversalTime().ToString('o'); step = $Step; result = $Result; detail = $Detail } |
    ConvertTo-Json | Set-Content -Path $StatusFile -Encoding UTF8
  Write-Output "[$Result] $Step $Detail"
}

function Remove-ResumeTask {
  if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    Write-Output "Removed one-time task '$TaskName'."
  }
}

$keepResumeTask = $false
try {
  # --- step 1: Hyper-V role ------------------------------------------------------------------
  if (-not $Continue) {
    $feature = Get-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All
    if ($feature.State -ne 'Enabled') {
      Write-Status 'step1-hyperv' 'RUNNING' 'enabling Microsoft-Hyper-V (all components)'
      $result = Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V -All -NoRestart
      if ($result.RestartNeeded) {
        $user = "$env:USERDOMAIN\$env:USERNAME"
        $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Continue"
        $trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
        $taskPrincipal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest
        Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $taskPrincipal -Force | Out-Null
        $keepResumeTask = $true  # 'finally' must NOT delete the task we need after the restart
        Write-Status 'step1-hyperv' 'RESTART-PENDING' "restart in $RestartDelaySeconds s; resumes at logon (task $TaskName)"
        & shutdown.exe /r /t $RestartDelaySeconds /c "PFA lab: restarting in $([int]($RestartDelaySeconds/60)) min to finish enabling Hyper-V. Save your work. Cancel with: shutdown /a"
        return
      }
    }
    Write-Status 'step1-hyperv' 'OK' 'Hyper-V role enabled'
  }

  # After the restart: make sure the Hyper-V management service is up.
  $vmms = Get-Service -Name vmms -ErrorAction SilentlyContinue
  if (-not $vmms) { throw 'Hyper-V management service (vmms) not found after enabling the role.' }
  if ($vmms.Status -ne 'Running') { Start-Service vmms }
  Write-Status 'step1-hyperv' 'OK' 'vmms running'

  # --- step 2: remove the legacy WinRM path (DEC-015: no remote management interface) ---------
  # Every winrm call goes through cmd.exe so Windows PowerShell 5.1 never turns
  # winrm's stderr ('listener not found') into a terminating error.
  foreach ($transport in 'HTTPS', 'HTTP') {
    & cmd.exe /c "winrm delete winrm/config/Listener?Address=IP:127.0.0.1+Transport=$transport >nul 2>&1"
  }
  Get-ChildItem Cert:\LocalMachine\My | Where-Object FriendlyName -eq 'PFA lab WinRM loopback' | Remove-Item
  Remove-Item 'C:\pfa-lab\winrm' -Recurse -Force -ErrorAction SilentlyContinue
  if (Get-LocalUser -Name 'pfa-hyperv' -ErrorAction SilentlyContinue) {
    & icacls.exe 'C:\pfa-lab' /remove "$env:COMPUTERNAME\pfa-hyperv" /T /Q | Out-Null
    Remove-LocalUser -Name 'pfa-hyperv'
  }
  $listeners = (& cmd.exe /c 'winrm enumerate winrm/config/listener 2>&1') -join "`n"
  if ($listeners -notmatch 'Address') {
    # No listener left: return WinRM to its original state (stopped, manual start).
    Stop-Service -Name WinRM -ErrorAction SilentlyContinue
    Set-Service -Name WinRM -StartupType Manual
  }
  Write-Status 'step2-cleanup' 'OK' 'legacy WinRM listener, certificate and pfa-hyperv account removed'

  # --- step 3: terraform apply (lab) -------------------------------------------------------------
  . (Join-Path $Repo 'scripts\Import-DotEnv.ps1')
  foreach ($required in 'C:\pfa-lab\images\ubuntu-24.04-20261017-base.vhdx', "$env:USERPROFILE\.ssh\pfa_lab_ed25519.pub") {
    if (-not (Test-Path $required)) { throw "Missing prerequisite: $required" }
  }
  $tf = (Get-Command terraform -ErrorAction SilentlyContinue).Source
  if (-not $tf) { $tf = Join-Path $env:LOCALAPPDATA 'Microsoft\WinGet\Links\terraform.exe' }
  $planFile = Join-Path $LabEnv 'bootstrap.tfplan'

  Write-Status 'step3-apply' 'RUNNING' 'terraform init + plan'
  & $tf "-chdir=$LabEnv" init -input=false -no-color
  if ($LASTEXITCODE -ne 0) { throw 'terraform init failed' }
  & $tf "-chdir=$LabEnv" plan -input=false -no-color -var lab_mode=build "-out=$planFile"
  if ($LASTEXITCODE -ne 0) { throw 'terraform plan failed' }

  Write-Status 'step3-apply' 'RUNNING' 'terraform apply of the saved plan'
  & $tf "-chdir=$LabEnv" apply -input=false -no-color $planFile
  $applyCode = $LASTEXITCODE
  Remove-Item $planFile -ErrorAction SilentlyContinue
  if ($applyCode -ne 0) { throw 'terraform apply failed (see the log above): spike SP-6' }

  # First boot check (cloud-init): SSH reachable on the running VMs.
  $targets = @{ 'vm-bastion' = '10.10.10.10'; 'vm-web' = '10.10.10.20'; 'vm-k3s' = '10.10.10.30' }
  $deadline = (Get-Date).AddMinutes(10)
  $pending = [System.Collections.Generic.List[string]]::new([string[]]$targets.Keys)
  while ($pending.Count -gt 0 -and (Get-Date) -lt $deadline) {
    foreach ($name in @($pending)) {
      $client = New-Object System.Net.Sockets.TcpClient
      try { if ($client.ConnectAsync($targets[$name], 22).Wait(2000)) { $pending.Remove($name) | Out-Null } } catch { } finally { $client.Dispose() }
    }
    if ($pending.Count -gt 0) { Start-Sleep -Seconds 10 }
  }
  if ($pending.Count -gt 0) {
    Write-Status 'step3-apply' 'APPLIED-SSH-PENDING' "applied, but SSH not reachable after 10 min on: $($pending -join ', ')"
  }
  else {
    Write-Status 'step3-apply' 'OK' 'lab applied (build mode); SSH reachable on bastion, web, k3s'
  }
}
catch {
  Write-Status 'bootstrap' 'FAILED' $_.Exception.Message
}
finally {
  if (-not $keepResumeTask) { Remove-ResumeTask }
  try { Stop-Transcript | Out-Null } catch { }
}
