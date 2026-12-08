#Requires -RunAsAdministrator
#Requires -Modules Hyper-V
<#
.SYNOPSIS
    Deletes the ServerGuard Hyper-V lab: the SG-DC1/SG-DC2/SG-CL1 VMs and their disks, the SGLab switch and NAT.
    Only touches objects with those exact names. Base images are kept unless -IncludeBaseImages (they take 20+ minutes to rebuild).
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [string]$LabPath = 'E:\SGLab',
    [switch]$IncludeBaseImages
)
$ErrorActionPreference = 'Stop'
foreach ($name in 'SG-DC1', 'SG-DC2', 'SG-CL1') {
    $vm = Get-VM -Name $name -ErrorAction SilentlyContinue
    if (-not $vm) { continue }
    if ($PSCmdlet.ShouldProcess($name, 'Delete VM and its disk')) {
        Stop-VM -VM $vm -TurnOff -Force -ErrorAction SilentlyContinue
        $disks = $vm.HardDrives.Path
        Remove-VM -VM $vm -Force
        $disks | Where-Object { $_ -and (Test-Path $_) } | Remove-Item -Force
        Remove-Item (Join-Path $LabPath $name) -Recurse -Force -ErrorAction SilentlyContinue
    }
}
if ((Get-NetNat -Name 'SGLabNat' -ErrorAction SilentlyContinue) -and $PSCmdlet.ShouldProcess('SGLabNat', 'Remove NAT')) { Remove-NetNat -Name 'SGLabNat' -Confirm:$false }
if ((Get-VMSwitch -Name 'SGLab' -ErrorAction SilentlyContinue) -and $PSCmdlet.ShouldProcess('SGLab', 'Remove switch')) { Remove-VMSwitch -Name 'SGLab' -Force }
if ($IncludeBaseImages) {
    Get-ChildItem $LabPath -Filter 'base-*.vhdx' -ErrorAction SilentlyContinue | ForEach-Object {
        if ($PSCmdlet.ShouldProcess($_.FullName, 'Delete base image')) { Remove-Item $_.FullName -Force }
    }
}
# MFA secrets and the standby key belong to VMs that no longer exist (lab-secrets.json is kept for the next build).
Get-ChildItem $LabPath -Include 'mfa-*.txt', 'standby-key.txt' -Recurse -ErrorAction SilentlyContinue | Remove-Item -Force
Write-Host 'Lab removed.' -ForegroundColor Green
