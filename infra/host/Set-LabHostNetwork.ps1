#Requires -Version 5.1
<#
.SYNOPSIS
  Host-side network configuration for the PFA lab (called by Terraform).

.DESCRIPTION
  Apply : sets the host IP on "vEthernet (<switch>)", creates/removes the NetNat
          (present only in build mode) and (re)creates the Windows Defender
          Firewall rules of group "PFA Lab":
            - allow inbound TCP <AgentPorts> from <AgentSourceIps> on the lab vNIC
            - block inbound anything from <BlockedIps> (attacker VM)
  Remove: deletes the NetNat and the firewall rules (the switch itself is
          removed by Terraform).

  Idempotent. Must run elevated. Called from
  infra/terraform/modules/hyperv-lab-network (terraform_data local-exec).
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)][ValidateSet('Apply', 'Remove')] [string] $Action,
  [Parameter(Mandatory)] [string] $SwitchName,
  [Parameter(Mandatory)] [string] $LabCidr,
  [string] $HostIp,
  [int] $PrefixLength = 24,
  [switch] $NatEnabled,
  [string] $AgentSourceIps = '',
  [string] $AgentPorts = '1514,1515',
  [string] $BlockedIps = ''
)

$ErrorActionPreference = 'Stop'
$RuleGroup = 'PFA Lab'
$NatName = "$SwitchName-nat"
$Alias = "vEthernet ($SwitchName)"

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'Set-LabHostNetwork.ps1 must run in an elevated (Administrator) terminal.'
}

function Remove-LabRules {
  Get-NetFirewallRule -Group $RuleGroup -ErrorAction SilentlyContinue | Remove-NetFirewallRule
}

function Remove-LabNat {
  Get-NetNat -Name $NatName -ErrorAction SilentlyContinue | Remove-NetNat -Confirm:$false
}

if ($Action -eq 'Remove') {
  Remove-LabNat
  Remove-LabRules
  Write-Output "PFA lab host network removed (NAT '$NatName', firewall group '$RuleGroup')."
  return
}

# --- host IP on the lab vNIC ------------------------------------------------
$adapter = Get-NetAdapter -Name $Alias -ErrorAction SilentlyContinue
if (-not $adapter) { throw "Adapter '$Alias' not found: was the switch created?" }

Get-NetIPAddress -InterfaceAlias $Alias -AddressFamily IPv4 -ErrorAction SilentlyContinue |
  Where-Object { $_.IPAddress -ne $HostIp } |
  Remove-NetIPAddress -Confirm:$false
if (-not (Get-NetIPAddress -InterfaceAlias $Alias -IPAddress $HostIp -ErrorAction SilentlyContinue)) {
  New-NetIPAddress -InterfaceAlias $Alias -IPAddress $HostIp -PrefixLength $PrefixLength | Out-Null
}

# --- NAT: build mode only ----------------------------------------------------
Remove-LabNat
if ($NatEnabled) {
  New-NetNat -Name $NatName -InternalIPInterfaceAddressPrefix $LabCidr | Out-Null
  Write-Output "BUILD mode: NAT '$NatName' enabled for $LabCidr (Internet egress ON)."
}
else {
  Write-Output "RUN mode: no NAT, the lab has no Internet egress."
}

# --- firewall rules ------------------------------------------------------------
Remove-LabRules
$agents = @($AgentSourceIps -split ',' | Where-Object { $_ })
$ports = @($AgentPorts -split ',' | Where-Object { $_ })
if ($agents.Count -gt 0 -and $ports.Count -gt 0) {
  New-NetFirewallRule -Group $RuleGroup -DisplayName 'PFA Lab - Wazuh agents to platform' `
    -Direction Inbound -Action Allow -Protocol TCP -LocalPort $ports -RemoteAddress $agents `
    -InterfaceAlias $Alias -Profile Any | Out-Null
}
$blocked = @($BlockedIps -split ',' | Where-Object { $_ })
if ($blocked.Count -gt 0) {
  # Block rules take precedence over allow rules in Windows Defender Firewall.
  New-NetFirewallRule -Group $RuleGroup -DisplayName 'PFA Lab - block attacker to host' `
    -Direction Inbound -Action Block -RemoteAddress $blocked -InterfaceAlias $Alias -Profile Any | Out-Null
}
Write-Output "PFA lab host network applied: $Alias = $HostIp/$PrefixLength; firewall group '$RuleGroup'."
