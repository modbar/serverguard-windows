#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Installs (or upgrades) ServerGuard as a Windows Service on this server.

.EXAMPLE
    .\Install-ServerGuard.ps1
    .\Install-ServerGuard.ps1 -Port 9443 -SuperAdmins 'CONTOSO\Domain Admins','CONTOSO\it.manager'
    .\Install-ServerGuard.ps1 -CertThumbprint 'AB12...'   # use an existing (e.g. AD CS issued) certificate
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 65535)]
    [int]$Port = 8443,

    # Accounts or AD groups that get the SuperAdmin role. Default: Domain Admins (if domain-joined) + the installing user.
    [string[]]$SuperAdmins = @(),

    [string]$InstallDir = (Join-Path $env:ProgramFiles 'ServerGuard'),

    # Thumbprint of an existing certificate in LocalMachine\My. If omitted, a self-signed certificate is created.
    [string]$CertThumbprint,

    [switch]$SkipFirewall,

    # Used by ServerGuard-Setup.exe: files are already in $InstallDir, only configure.
    [switch]$NoCopy,

    # Optional transcript file (Setup.exe writes one next to the program).
    [string]$LogPath
)

$ErrorActionPreference = 'Stop'
$ServiceName = 'ServerGuard'
$source = Join-Path $PSScriptRoot 'app'
$exe = Join-Path $InstallDir 'ServerGuard.exe'
$dataDir = Join-Path $env:ProgramData 'ServerGuard'

function Write-Step($text) { Write-Host "==> $text" -ForegroundColor Cyan }

if ($LogPath) { Start-Transcript -Path $LogPath -Force | Out-Null }

# "-File" passes a comma list as ONE string — accept 'A\x,B\y' as well as an array.
$SuperAdmins = @($SuperAdmins | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })

if ($NoCopy) {
    if (-not (Test-Path $exe)) { throw "ServerGuard.exe not found in '$InstallDir'." }
} elseif (-not (Test-Path (Join-Path $source 'ServerGuard.exe'))) {
    throw "Application files not found in '$source'. Run this script from the extracted package folder."
}

# ---------------------------------------------------------------- 1. Stop existing service (upgrade)
$service = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($service -and $service.Status -ne 'Stopped') {
    Write-Step 'Stopping existing ServerGuard service'
    Stop-Service -Name $ServiceName -Force
    $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(60))
}

# ---------------------------------------------------------------- 2. Copy application files
if (-not $NoCopy) {
    Write-Step "Copying files to $InstallDir"
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    # /XD setup keeps the installer's own scripts folder when upgrading a Setup.exe install.
    robocopy $source $InstallDir /MIR /XF appsettings.Production.json /XD setup /NFL /NDL /NJH /NJS /NP | Out-Null
    if ($LASTEXITCODE -ge 8) { throw "robocopy failed with exit code $LASTEXITCODE" }
}

# ---------------------------------------------------------------- 3. Data directory (keys, audit, MFA secrets)
Write-Step "Securing data directory $dataDir"
New-Item -ItemType Directory -Force -Path $dataDir | Out-Null
# SYSTEM (S-1-5-18) and Administrators (S-1-5-32-544) only, no inherited permissions.
icacls $dataDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Failed to set permissions on data directory.' }

# ---------------------------------------------------------------- 4. HTTPS certificate
$fqdn = [System.Net.Dns]::GetHostEntry([string]::Empty).HostName
if ($CertThumbprint) {
    $cert = Get-Item -Path ("Cert:\LocalMachine\My\" + ($CertThumbprint -replace '\s', ''))
} else {
    $cert = Get-ChildItem Cert:\LocalMachine\My |
        Where-Object { $_.FriendlyName -eq 'ServerGuard' -and $_.HasPrivateKey -and $_.NotAfter -gt (Get-Date).AddDays(30) } |
        Sort-Object NotAfter -Descending | Select-Object -First 1
    if ($cert) {
        Write-Step "Reusing existing ServerGuard certificate ($($cert.Thumbprint))"
    } else {
        Write-Step "Creating self-signed certificate for $fqdn"
        $cert = New-SelfSignedCertificate -DnsName $fqdn, $env:COMPUTERNAME, 'localhost' `
            -CertStoreLocation Cert:\LocalMachine\My -FriendlyName 'ServerGuard' `
            -NotAfter (Get-Date).AddYears(2) -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 `
            -KeyExportPolicy NonExportable
    }
}

# ---------------------------------------------------------------- 5. Role mapping + production config
$isDomainJoined = (Get-CimInstance Win32_ComputerSystem).PartOfDomain
if ($SuperAdmins.Count -eq 0) {
    $SuperAdmins = @("$env:USERDOMAIN\$env:USERNAME")
    if ($isDomainJoined) { $SuperAdmins = @("$env:USERDOMAIN\Domain Admins") + $SuperAdmins }
}
# Index 0 keeps BUILTIN\Administrators from appsettings.json; the rest come after it.
$superAdminList = @('BUILTIN\Administrators') + ($SuperAdmins | Where-Object { $_ -ne 'BUILTIN\Administrators' })

$config = [ordered]@{
    Urls        = "https://*:$Port"
    ServerGuard = [ordered]@{
        Https        = @{ Thumbprint = $cert.Thumbprint }
        RoleMappings = @{ SuperAdmin = $superAdminList }
    }
}
$configPath = Join-Path $InstallDir 'appsettings.Production.json'
Write-Step "Writing $configPath"
$config | ConvertTo-Json -Depth 5 | Set-Content -Path $configPath -Encoding UTF8

# ---------------------------------------------------------------- 6. Windows Service
# ServerGuard.exe registers itself: delayed auto-start, restart on any failure, protected runtime folder.
Write-Step 'Registering Windows Service'
& $exe service install
if ($LASTEXITCODE -ne 0) { throw "ServerGuard.exe service install failed (exit $LASTEXITCODE)." }

# ---------------------------------------------------------------- 7. Firewall (Domain + Private profiles only)
if (-not $SkipFirewall) {
    Write-Step "Opening TCP $Port (Domain/Private profiles)"
    Get-NetFirewallRule -DisplayName 'ServerGuard HTTPS' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    New-NetFirewallRule -DisplayName 'ServerGuard HTTPS' -Direction Inbound -Protocol TCP -LocalPort $Port `
        -Action Allow -Profile Domain, Private | Out-Null
}

# ---------------------------------------------------------------- 7b. Audit policy (attack detection)
# The detection engine reads failed logons, Kerberos, lockouts and group changes from the Security log.
# Subcategory GUIDs work on every OS language. A domain GPO with advanced audit settings may override these.
Write-Step 'Enabling security auditing used by attack detection'
$audit = @{
    '{0CCE9215-69AE-11D9-BED3-505054503030}' = 'both'     # Logon (4625)
    '{0CCE9217-69AE-11D9-BED3-505054503030}' = 'failure'  # Account Lockout
    '{0CCE923F-69AE-11D9-BED3-505054503030}' = 'both'     # Credential Validation (4776)
    '{0CCE9242-69AE-11D9-BED3-505054503030}' = 'both'     # Kerberos Authentication Service (4771)
    '{0CCE9240-69AE-11D9-BED3-505054503030}' = 'both'     # Kerberos Service Ticket Operations (4769)
    '{0CCE9237-69AE-11D9-BED3-505054503030}' = 'success'  # Security Group Management (4728/4732/4756)
    '{0CCE9235-69AE-11D9-BED3-505054503030}' = 'success'  # User Account Management (4720, 4740)
}
foreach ($guid in $audit.Keys) {
    $failure = if ($audit[$guid] -in 'both', 'failure') { 'enable' } else { 'disable' }
    $success = if ($audit[$guid] -in 'both', 'success') { 'enable' } else { 'disable' }
    & auditpol.exe /set /subcategory:$guid /success:$success /failure:$failure | Out-Null
    if ($LASTEXITCODE -ne 0) { Write-Warning "auditpol could not set $guid (exit $LASTEXITCODE)" }
}

# ---------------------------------------------------------------- 8. Start + health check
Write-Step 'Starting service'
& $exe service start
if ($LASTEXITCODE -ne 0) { Write-Warning 'Service did not report Running; see the health check and logs below.' }
# First start unpacks the single-file runtime, so allow up to ~2 minutes.
$healthy = $false
for ($i = 0; $i -lt 60 -and -not $healthy; $i++) {
    Start-Sleep -Seconds 2
    $out = & curl.exe -sk --max-time 3 "https://localhost:$Port/api/health" 2>$null
    $healthy = $out -match '"ok"'
}

Write-Host ''
if ($healthy) {
    Write-Host 'ServerGuard is running.' -ForegroundColor Green
} else {
    Write-Warning "Service did not answer the health check. Run: `"$exe`" doctor   Logs: $dataDir\logs"
}
Write-Host "  URL          : https://${fqdn}:$Port"
Write-Host "  Certificate  : $($cert.Thumbprint)  (expires $($cert.NotAfter.ToString('yyyy-MM-dd')))"
Write-Host "  SuperAdmins  : $($superAdminList -join ', ')"
Write-Host "  Data folder  : $dataDir"
Write-Host ''
Write-Host 'Next: open the URL, sign in with a SuperAdmin account and set up two-factor authentication.' -ForegroundColor Yellow

if ($LogPath) { Stop-Transcript | Out-Null }
# Exit code 3 = installed but health check failed (Setup.exe shows a warning instead of failing).
if (-not $healthy) { exit 3 }
exit 0
