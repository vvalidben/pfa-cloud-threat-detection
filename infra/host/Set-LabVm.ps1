#Requires -Version 5.1
#Requires -Modules Hyper-V
<#
.SYNOPSIS
  Create, update the power state of, or remove one lab VM with native Hyper-V
  PowerShell. Called by Terraform (infra/terraform/modules/hyperv-vm) through
  terraform_data local-exec. Must run ELEVATED (same terminal as the apply).

.DESCRIPTION
  Apply  : differencing OS disk on the read-only base image, a small FAT disk
           labelled CIDATA holding the cloud-init NoCloud seed (user-data,
           meta-data, network-config written by Terraform), Gen 2 VM with Secure
           Boot (MicrosoftUEFICertificateAuthority), dynamic memory, static MAC,
           MAC spoofing off, DHCP/router guard on. Idempotent: an existing VM is
           left as is (Terraform replaces the VM when hardware or seed changes).
  Power  : desired power state (Running/Off), port mirroring mode and notes (tags).
  Remove : turn off, delete the VM and its folder (OS disk + seed disk).
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)][ValidateSet('Apply', 'Power', 'Remove')] [string] $Action,
  [Parameter(Mandatory)][ValidatePattern('^vm-[a-z0-9-]+$')] [string] $Name,
  [Parameter(Mandatory)] [string] $VmRoot,
  [string] $BaseImage,
  [string] $SwitchName,
  [string] $MacAddress,
  [int] $Cpu = 1,
  [long] $MemStartupMB = 1024,
  [long] $MemMinMB = 512,
  [long] $MemMaxMB = 1024,
  [ValidateSet('Running', 'Off')] [string] $State = 'Running',
  [ValidateSet('None', 'Source', 'Destination')] [string] $PortMirroring = 'None',
  [string] $SeedDir,
  [string] $NotesJson = '{}'
)
$ErrorActionPreference = 'Stop'

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'Set-LabVm.ps1 must run in an elevated (Administrator) terminal.'
}

$vmDir = Join-Path $VmRoot $Name
$osDisk = Join-Path $vmDir 'os.vhdx'
$seedDisk = Join-Path $vmDir 'seed.vhdx'

function New-SeedDisk {
  # FAT volume labelled CIDATA: cloud-init's NoCloud datasource reads it at first boot.
  if (Test-Path $seedDisk) { Remove-Item $seedDisk -Force }
  New-VHD -Path $seedDisk -SizeBytes 64MB -Dynamic | Out-Null
  $mountPoint = Join-Path $env:TEMP "pfa-seed-$Name"
  $disk = Mount-VHD -Path $seedDisk -Passthru | Get-Disk
  try {
    Initialize-Disk -Number $disk.Number -PartitionStyle MBR
    $part = New-Partition -DiskNumber $disk.Number -UseMaximumSize
    Format-Volume -Partition $part -FileSystem FAT32 -NewFileSystemLabel 'CIDATA' -Confirm:$false | Out-Null
    # Mount on a folder, not a drive letter: no Explorer pop-ups, no letter conflicts.
    New-Item -ItemType Directory -Force -Path $mountPoint | Out-Null
    Add-PartitionAccessPath -DiskNumber $disk.Number -PartitionNumber $part.PartitionNumber -AccessPath $mountPoint
    foreach ($file in 'user-data', 'meta-data', 'network-config') {
      Copy-Item -Path (Join-Path $SeedDir $file) -Destination (Join-Path $mountPoint $file)
    }
    Remove-PartitionAccessPath -DiskNumber $disk.Number -PartitionNumber $part.PartitionNumber -AccessPath $mountPoint
  }
  finally {
    Dismount-VHD -Path $seedDisk
    Remove-Item $mountPoint -Force -ErrorAction SilentlyContinue
  }
}

function Set-Power {
  $vm = Get-VM -Name $Name
  Set-VM -Name $Name -Notes $NotesJson
  Set-VMNetworkAdapter -VMName $Name -PortMirroring $PortMirroring
  if ($State -eq 'Running' -and $vm.State -ne 'Running') { Start-VM -Name $Name }
  if ($State -eq 'Off' -and $vm.State -ne 'Off') { Stop-VM -Name $Name -Force } # graceful shutdown via integration services
  Write-Output "$Name : state=$((Get-VM -Name $Name).State) mirroring=$PortMirroring"
}

switch ($Action) {
  'Remove' {
    $vm = Get-VM -Name $Name -ErrorAction SilentlyContinue
    if ($vm) {
      if ($vm.State -ne 'Off') { Stop-VM -Name $Name -TurnOff -Force }
      Remove-VM -Name $Name -Force
    }
    if (Test-Path $vmDir) { Remove-Item -Path $vmDir -Recurse -Force }
    Write-Output "$Name removed (VM and disks)."
  }
  'Power' { Set-Power }
  'Apply' {
    foreach ($required in $BaseImage, $SeedDir) {
      if (-not (Test-Path $required)) { throw "Missing input: $required" }
    }
    if (Get-VM -Name $Name -ErrorAction SilentlyContinue) {
      Write-Output "$Name already exists: left unchanged (Terraform replaces it when hardware or seed change)."
      return
    }
    New-Item -ItemType Directory -Force -Path $vmDir | Out-Null
    if (-not (Test-Path $osDisk)) { New-VHD -Path $osDisk -ParentPath $BaseImage -Differencing | Out-Null }
    New-SeedDisk
    New-VM -Name $Name -Generation 2 -MemoryStartupBytes ($MemStartupMB * 1MB) -VHDPath $osDisk -Path $VmRoot -SwitchName $SwitchName | Out-Null
    Set-VM -Name $Name -ProcessorCount $Cpu -DynamicMemory -MemoryMinimumBytes ($MemMinMB * 1MB) -MemoryMaximumBytes ($MemMaxMB * 1MB) `
      -AutomaticStartAction Nothing -AutomaticStopAction ShutDown -CheckpointType Production -Notes $NotesJson
    Add-VMHardDiskDrive -VMName $Name -Path $seedDisk
    $osDrive = Get-VMHardDiskDrive -VMName $Name | Where-Object Path -eq $osDisk
    Set-VMFirmware -VMName $Name -EnableSecureBoot On -SecureBootTemplate MicrosoftUEFICertificateAuthority -FirstBootDevice $osDrive
    Set-VMNetworkAdapter -VMName $Name -StaticMacAddress $MacAddress -MacAddressSpoofing Off -DhcpGuard On -RouterGuard On -PortMirroring $PortMirroring
    Write-Output "$Name created (Gen2, Secure Boot, $Cpu vCPU, $MemMinMB-$MemMaxMB MB, MAC $MacAddress)."
  }
}
