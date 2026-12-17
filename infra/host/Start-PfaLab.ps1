#Requires -Version 5.1
<#
.SYNOPSIS
  Start a PFA session in the order the 16 GB laptop needs:
    1. lab VMs (Hyper-V reserves their startup memory first; one UAC prompt)
    2. Docker Desktop (WSL VM capped at 4 GB in %USERPROFILE%\.wslconfig)
    3. optionally stop the containers of OTHER Compose projects and set their
       restart policy to "no" (-StopOtherContainers): they auto-start with Docker
       and starved the lab on 2026-12-16 (containers, images, volumes are kept;
       undo per container with: docker update --restart unless-stopped <name>)
    4. the SIEM: python scripts/siem.py up (compose up + bootstrap)

.NOTES
  Run from a normal (non-elevated) terminal: Docker Desktop must run as the user.
  Close other heavy work first (browsers, test runners, other agents): three VMs
  + Wazuh need about 7 GB of free RAM.
#>
[CmdletBinding()]
param(
  [switch] $StopOtherContainers,
  [string[]] $Vms = @('vm-k3s', 'vm-bastion', 'vm-web'),
  [int] $DockerTimeoutSeconds = 300
)
$ErrorActionPreference = 'Stop'
$Repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$Project = 'pfa-siem'

function Get-FreeRamGB { [math]::Round((Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory / 1MB, 1) }

# --- 1. VMs (elevated child process: Start-VM needs Administrator) -----------------
Write-Output "free RAM before VMs: $(Get-FreeRamGB) GB"
$vmList = ($Vms | ForEach-Object { "'$_'" }) -join ','
$log = Join-Path $env:TEMP 'pfa-start-vms.log'
$cmd = "foreach (`$n in @($vmList)) { `$vm = Get-VM -Name `$n; if (`$vm.State -ne 'Running') { try { Start-VM -Name `$n -ErrorAction Stop; Start-Sleep 15 } catch { ('ERROR ' + `$n + ': ' + `$_.Exception.Message.Split([char]10)[0]) | Add-Content '$log' } } }; Get-VM | Format-Table Name,State,MemoryAssigned -AutoSize | Out-String | Add-Content '$log'"
Remove-Item $log -ErrorAction SilentlyContinue
Start-Process powershell.exe -Verb RunAs -Wait -WindowStyle Hidden -ArgumentList '-NoProfile', '-Command', $cmd
Get-Content $log
if (Select-String -Path $log -Pattern '^ERROR' -Quiet) { throw 'A VM did not start (usually not enough free memory): close other work and re-run.' }

# --- 2. Docker Desktop ----------------------------------------------------------------
& docker desktop start --detach 2>$null | Out-Null
$deadline = (Get-Date).AddSeconds($DockerTimeoutSeconds)
do {
  & cmd.exe /c 'docker ps -q >nul 2>&1'
  if ($LASTEXITCODE -eq 0) { break }
  Start-Sleep 3
} while ((Get-Date) -lt $deadline)
if ($LASTEXITCODE -ne 0) { throw "Docker engine not ready after $DockerTimeoutSeconds s." }
Write-Output 'Docker engine ready.'

# --- 3. other projects' containers --------------------------------------------------------
if ($StopOtherContainers) {
  $others = @(& docker ps -q --filter "label=com.docker.compose.project" | ForEach-Object {
      $p = & docker inspect -f '{{index .Config.Labels "com.docker.compose.project"}}' $_
      if ($p -ne $Project) { $_ } })
  $others += @(& docker ps -q --filter 'label!=com.docker.compose.project')
  $others = $others | Where-Object { $_ } | Select-Object -Unique
  if ($others.Count -gt 0) {
    & docker update --restart=no $others | Out-Null
    & docker stop -t 10 $others | Out-Null
    Write-Output "Stopped $($others.Count) container(s) of other projects (restart policy now 'no')."
  }
}

# --- 4. SIEM ---------------------------------------------------------------------------------
Push-Location $Repo
try { & (Join-Path $Repo '.venv\Scripts\python.exe') scripts\siem.py up }
finally { Pop-Location }
Write-Output "free RAM after start: $(Get-FreeRamGB) GB"
