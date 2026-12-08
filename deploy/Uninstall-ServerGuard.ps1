#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Removes the ServerGuard service, program files and firewall rule.
    The data folder (vault keys, audit log, MFA secrets) is KEPT unless -RemoveData is given.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [string]$InstallDir = (Join-Path $env:ProgramFiles 'ServerGuard'),
    [switch]$RemoveData,
    [switch]$RemoveCertificate,

    # Used by the Setup.exe uninstaller, which deletes the program files itself.
    [switch]$KeepFiles
)

$ErrorActionPreference = 'Stop'
$ServiceName = 'ServerGuard'

$service = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($service) {
    if ($service.Status -ne 'Stopped') {
        Stop-Service -Name $ServiceName -Force
        $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(60))
    }
    sc.exe delete $ServiceName | Out-Null
    Write-Host 'Service removed.'
}

Get-NetFirewallRule -DisplayName 'ServerGuard HTTPS' -ErrorAction SilentlyContinue | Remove-NetFirewallRule

if (-not $KeepFiles -and (Test-Path $InstallDir)) {
    Remove-Item -Recurse -Force $InstallDir
    Write-Host "Removed $InstallDir"
}

if ($RemoveCertificate) {
    Get-ChildItem Cert:\LocalMachine\My | Where-Object FriendlyName -eq 'ServerGuard' | Remove-Item
    Write-Host 'Removed ServerGuard self-signed certificate(s).'
}

$dataDir = Join-Path $env:ProgramData 'ServerGuard'

# Unpacked single-file runtime: a cache, always safe to delete (recreated on next start).
$runtimeCache = Join-Path $dataDir 'runtime'
if (Test-Path $runtimeCache) { Remove-Item -Recurse -Force $runtimeCache -ErrorAction SilentlyContinue }

if ($RemoveData -and (Test-Path $dataDir)) {
    if ($PSCmdlet.ShouldProcess($dataDir, 'Permanently delete vault keys, audit log and MFA secrets')) {
        Remove-Item -Recurse -Force $dataDir
        Write-Host "Removed $dataDir"
    }
} elseif (Test-Path $dataDir) {
    Write-Host "Data kept in $dataDir (use -RemoveData to delete it)."
}
