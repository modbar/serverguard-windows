#Requires -RunAsAdministrator
#Requires -Modules Hyper-V
<#
.SYNOPSIS
    End-to-end checks of ServerGuard inside the Hyper-V lab built by New-Lab.ps1.
    Talks to the real API on SG-DC1/SG-DC2 (Windows auth + MFA) through PowerShell Direct and prints PASS/FAIL per check.

.DESCRIPTION
    Every change the checks make stays inside the lab and is cleaned up: a test OU "SG-E2E" with one user
    (created and deleted), a standby pairing DC1 -> DC2, and the agent on SG-CL1.
    The first run enrolls MFA for LAB\Administrator on each server; the TOTP secret is saved in <LabPath>\mfa-<vm>.txt
    so later runs (and you, in an authenticator app) can sign in.

.EXAMPLE
    .\Test-Lab.ps1
    .\Test-Lab.ps1 -Skip agent,standby
#>
[CmdletBinding()]
param(
    [string]$LabPath = 'E:\SGLab',
    [ValidateSet('core', 'standby', 'agent')][string[]]$Skip = @()
)

$ErrorActionPreference = 'Stop'
$secrets = Get-Content (Join-Path $LabPath 'lab-secrets.json') -Raw | ConvertFrom-Json
$securePw = ConvertTo-SecureString $secrets.AdminPassword -AsPlainText -Force
$domainCred = New-Object pscredential("$($secrets.NetBiosName)\Administrator", $securePw)
$results = New-Object System.Collections.Generic.List[object]

# Helpers that run inside the guest. Kept as text so every phase can load them with one line.
$lib = @'
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
[Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }   # lab self-signed certificate, localhost only
$script:base = 'https://localhost:8443'
$script:web = New-Object Microsoft.PowerShell.Commands.WebRequestSession
$script:rows = New-Object System.Collections.Generic.List[object]

function Get-Totp([string]$b32) {
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; $bits = ''
    foreach ($c in $b32.TrimEnd('=').ToUpper().ToCharArray()) { $bits += [Convert]::ToString($alphabet.IndexOf($c), 2).PadLeft(5, '0') }
    $key = New-Object byte[] ([math]::Floor($bits.Length / 8))
    for ($i = 0; $i -lt $key.Length; $i++) { $key[$i] = [Convert]::ToByte($bits.Substring($i * 8, 8), 2) }
    $counter = [BitConverter]::GetBytes([long][math]::Floor(([DateTimeOffset]::UtcNow.ToUnixTimeSeconds()) / 30))
    if ([BitConverter]::IsLittleEndian) { [Array]::Reverse($counter) }
    $hash = (New-Object Security.Cryptography.HMACSHA1 (, $key)).ComputeHash($counter)
    $o = $hash[19] -band 0xf
    # [int] casts matter: -shl on a byte stays a byte and silently truncates.
    $code = (([int]$hash[$o] -band 0x7f) -shl 24) -bor ([int]$hash[$o + 1] -shl 16) -bor ([int]$hash[$o + 2] -shl 8) -bor [int]$hash[$o + 3]
    ($code % 1000000).ToString('000000')
}

function Invoke-SG([string]$method, [string]$path, $body = $null, [switch]$Raw) {
    $p = @{ Uri = "$script:base$path"; Method = $method; Credential = $script:cred; WebSession = $script:web; UseBasicParsing = $true }
    if ($null -ne $body) { $p.Body = ($body | ConvertTo-Json -Depth 8 -Compress); $p.ContentType = 'application/json; charset=utf-8' }
    if ($Raw) { return Invoke-WebRequest @p }
    Invoke-RestMethod @p
}

function Connect-SG([pscredential]$cred, [string]$mfaSecret) {
    $script:cred = $cred
    $deadline = (Get-Date).AddMinutes(5)
    while ($true) { try { $me = Invoke-SG GET '/api/auth/me'; break } catch { if ((Get-Date) -gt $deadline) { throw }; Start-Sleep 10 } }
    if (-not $me.mfaRequired -or $me.mfaVerified) { return $mfaSecret }
    if (-not $me.mfaEnrolled) {
        $mfaSecret = (Invoke-SG POST '/api/auth/mfa/enroll').secret
        Invoke-SG POST '/api/auth/mfa/confirm' @{ code = (Get-Totp $mfaSecret) } | Out-Null
    } else {
        if (-not $mfaSecret) { throw 'MFA is enrolled but the secret file is missing; reset MFA for Administrator from the dashboard.' }
        Invoke-SG POST '/api/auth/mfa/verify' @{ code = (Get-Totp $mfaSecret) } | Out-Null
    }
    $mfaSecret
}

function Check([string]$name, [scriptblock]$test) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    try { $detail = & $test; $script:rows.Add([pscustomobject]@{ Check = $name; Result = 'PASS'; Detail = "$detail"; Ms = $sw.ElapsedMilliseconds }) }
    catch { $script:rows.Add([pscustomobject]@{ Check = $name; Result = 'FAIL'; Detail = $_.Exception.Message; Ms = $sw.ElapsedMilliseconds }) }
}
'@

function Get-MfaSecret([string]$vm) { $f = Join-Path $LabPath "mfa-$vm.txt"; if (Test-Path $f) { (Get-Content $f -Raw).Trim() } }
function Save-MfaSecret([string]$vm, [string]$secret) {
    if ($secret) { Set-Content (Join-Path $LabPath "mfa-$vm.txt") $secret -NoNewline -Encoding ASCII }
}
function Add-Rows($vm, $rows) { foreach ($r in $rows) { $r | Add-Member -NotePropertyName Server -NotePropertyValue $vm -PassThru | ForEach-Object { $results.Add($_) } } }

function Invoke-Phase([string]$vm, [string]$bodyText, [object[]]$extra = @()) {
    $out = Invoke-Command -VMName $vm -Credential $domainCred -ArgumentList (@($lib, $bodyText, $domainCred, (Get-MfaSecret $vm)) + $extra) -ScriptBlock {
        param($lib, $bodyText, $cred, $mfa)
        . ([scriptblock]::Create($lib))
        $mfa = Connect-SG $cred $mfa
        $phaseArgs = $args
        $value = & ([scriptblock]::Create($bodyText)) @phaseArgs
        [pscustomobject]@{ Mfa = $mfa; Rows = $script:rows.ToArray(); Value = $value }
    }
    Save-MfaSecret $vm $out.Mfa
    Add-Rows $vm $out.Rows
    $out.Value
}

# ---------- core checks on DC1 ----------
if ('core' -notin $Skip) {
    Write-Host '==> Core checks on SG-DC1' -ForegroundColor Cyan
    $bodyText = {
        Check 'auth: roles' { $me = Invoke-SG GET '/api/auth/me'; if (-not ($me.roles -contains 'SuperAdmin')) { throw "roles: $($me.roles -join ',')" }; $me.user }
        Check 'domain: status' { $j = Invoke-SG GET '/api/domain/status' | ConvertTo-Json -Compress -Depth 2; $j.Substring(0, [math]::Min(120, $j.Length)) }
        $domainDn = (Get-ADDomain).DistinguishedName
        $ouDn = "OU=SG-E2E,$domainDn"
        Check 'directory: create OU' {
            if (Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$ouDn'" -ErrorAction SilentlyContinue) { Set-ADOrganizationalUnit $ouDn -ProtectedFromAccidentalDeletion $false; Remove-ADOrganizationalUnit $ouDn -Recursive -Confirm:$false }
            (Invoke-SG POST '/api/directory/ous' @{ name = 'SG-E2E'; parentDn = $domainDn; description = 'ServerGuard E2E' }).dn
        }
        Check 'directory: create user' {
            $u = Invoke-SG POST '/api/directory/users' @{ givenName = 'E2E'; surname = 'Tester'; samAccountName = 'sg.e2e'; ouDn = $ouDn; changePasswordAtLogon = $true; enabled = $true }
            if (-not (Get-ADUser 'sg.e2e')) { throw 'user not in AD' }; 'sg.e2e'
        }
        Check 'directory: list users in OU' { $l = @(Invoke-SG GET "/api/directory/users?ou=$([uri]::EscapeDataString($ouDn))"); if ($l.Count -ne 1) { throw "count $($l.Count)" }; $l.Count }
        $userDn = (Get-ADUser 'sg.e2e').DistinguishedName
        $id = [uri]::EscapeDataString($userDn)
        Check 'directory: reset password' { $r = Invoke-SG POST "/api/directory/user/reset-password?id=$id" @{ changePasswordAtLogon = $true; unlock = $true }; if (-not $r.generatedPassword) { throw 'no password' }; 'generated' }
        Check 'directory: disable + enable' {
            Invoke-SG POST "/api/directory/account/disable?id=$id" | Out-Null; if ((Get-ADUser 'sg.e2e').Enabled) { throw 'still enabled' }
            Invoke-SG POST "/api/directory/account/enable?id=$id" | Out-Null; if (-not (Get-ADUser 'sg.e2e').Enabled) { throw 'still disabled' }; 'ok'
        }
        Check 'directory: delete user + OU' {
            Invoke-SG DELETE "/api/directory/user?id=$id" | Out-Null
            Invoke-SG DELETE "/api/directory/ous?id=$([uri]::EscapeDataString($ouDn))" | Out-Null
            if (Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$ouDn'") { throw 'OU still there' }; 'clean'
        }
        Check 'gpo: list + templates' { $g = @(Invoke-SG GET '/api/gpo/'); $t = @(Invoke-SG GET '/api/gpo/templates'); "$($g.Count) GPOs, $($t.Count) templates" }
        Check 'files: shares' { @(Invoke-SG GET '/api/files/shares').Count }
        Check 'security: overview' { $o = Invoke-SG GET '/api/security/overview'; ($o | ConvertTo-Json -Compress -Depth 1).Length }
        Check 'assessment: run' { $a = Invoke-SG POST '/api/assessment/run'; if ($a.error) { throw $a.error }; "score $($a.score) grade $($a.grade)" }
        Check 'privileged: overview' { $p = Invoke-SG GET '/api/privileged'; ($p | ConvertTo-Json -Compress -Depth 1).Length }
        Check 'approvals: list' { (Invoke-SG GET '/api/approvals' | ConvertTo-Json -Compress -Depth 2).Length }
        Check 'backup: capabilities' { $c = Invoke-SG GET '/api/backup/capabilities'; ($c | ConvertTo-Json -Compress -Depth 1).Length }
        Check 'reports: xlsx' {
            $r = Invoke-SG GET '/api/reports/download?sections=alerts,assessment,devices&format=xlsx&lang=ar' -Raw
            $b = $r.RawContentStream.ToArray(); if ($b[0] -ne 0x50 -or $b[1] -ne 0x4B) { throw 'not a zip' }; "$($b.Length) bytes"
        }
        Check 'audit: hash chain' { $v = Invoke-SG GET '/api/audit/verify'; if (-not $v.isValid) { throw ($v | ConvertTo-Json -Compress) }; ($v | ConvertTo-Json -Compress) }
        Check 'resilience: DC health' { $r = Invoke-SG GET '/api/resilience/dcs'; ($r | ConvertTo-Json -Compress -Depth 1).Length }
        (Invoke-SG GET '/api/agents/enrollment').command
    }.ToString()
    $enrollCommand = Invoke-Phase 'SG-DC1' $bodyText
}

# ---------- standby DC1 -> DC2 ----------
if ('standby' -notin $Skip) {
    Write-Host '==> Standby replication SG-DC1 -> SG-DC2' -ForegroundColor Cyan
    $keyFile = Join-Path $LabPath 'standby-key.txt'
    if (-not (Test-Path $keyFile)) {
        $b = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
        Set-Content $keyFile ([Convert]::ToBase64String($b)) -NoNewline -Encoding ASCII
    }
    $key = (Get-Content $keyFile -Raw).Trim()
    $fqdn2 = "SG-DC2.$($secrets.DomainName)"

    $bodyText = { param($k) Check 'standby: DC2 role = standby' { Invoke-SG PUT '/api/standby/settings' @{ role = 'standby'; sharedKey = $k; intervalMinutes = 15 } | Out-Null; 'ok' } }.ToString()
    Invoke-Phase 'SG-DC2' $bodyText @($key) | Out-Null

    $bodyText = { param($k, $peer)
        Check 'standby: DC1 role = primary + send' {
            Invoke-SG PUT '/api/standby/settings' @{ role = 'primary'; peerUrl = $peer; sharedKey = $k; intervalMinutes = 15 } | Out-Null
            Invoke-SG POST '/api/standby/send' | Out-Null
            $s = (Invoke-SG GET '/api/standby').status; if ($s.lastSendError) { throw $s.lastSendError }; "sent $($s.lastSentUtc)"
        }
    }.ToString()
    Invoke-Phase 'SG-DC1' $bodyText @($key, "https://${fqdn2}:8443") | Out-Null

    $bodyText = { Check 'standby: DC2 received snapshot' { $s = (Invoke-SG GET '/api/standby').status; if (-not $s.lastReceivedUtc) { throw 'nothing received' }; "$(@($s.snapshots).Count) snapshot(s) from $($s.lastReceivedFrom)" } }.ToString()
    Invoke-Phase 'SG-DC2' $bodyText | Out-Null
}

# ---------- agent on CL1 ----------
if ('agent' -notin $Skip -and (Get-VM -Name 'SG-CL1' -ErrorAction SilentlyContinue)) {
    Write-Host '==> Agent on SG-CL1' -ForegroundColor Cyan
    if (-not $enrollCommand) {
        $bodyText = { (Invoke-SG GET '/api/agents/enrollment').command }.ToString()
        $enrollCommand = Invoke-Phase 'SG-DC1' $bodyText
    }
    $dc1 = "SG-DC1.$($secrets.DomainName)"
    $installResult = Invoke-Command -VMName 'SG-CL1' -Credential $domainCred -ArgumentList $enrollCommand, $dc1 -ScriptBlock {
        param($command, $dc1)
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        [Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }
        if (Get-Service ServerGuardAgent -ErrorAction SilentlyContinue) { return 'already installed' }
        New-Item -ItemType Directory -Force C:\SGLab | Out-Null
        Invoke-WebRequest "https://${dc1}:8443/agent/ServerGuard.Agent.exe" -OutFile C:\SGLab\ServerGuard.Agent.exe -UseBasicParsing
        $argsText = $command -replace '^ServerGuard\.Agent\.exe\s+', ''
        $p = Start-Process C:\SGLab\ServerGuard.Agent.exe -ArgumentList $argsText -Wait -PassThru -NoNewWindow
        "exit $($p.ExitCode)"
    }
    $results.Add([pscustomobject]@{ Server = 'SG-CL1'; Check = 'agent: install'; Result = $(if ($installResult -match 'exit 0|already') { 'PASS' } else { 'FAIL' }); Detail = $installResult; Ms = 0 })

    $bodyText = {
        Check 'agent: CL1 reports in' {
            $deadline = (Get-Date).AddMinutes(4)
            while ($true) {
                $a = @(Invoke-SG GET '/api/agents/') | Where-Object { $_.machineName -eq 'SG-CL1' -and $_.online }
                if ($a) { return "online, agent $($a.agentVersion), cpu $($a.cpuPercent)%" }
                if ((Get-Date) -gt $deadline) { throw 'SG-CL1 not online after 4 minutes' }
                Start-Sleep 15
            }
        }
    }.ToString()
    Invoke-Phase 'SG-DC1' $bodyText | Out-Null
}

# ---------- report ----------
$results | Format-Table Server, Check, Result, Ms, Detail -AutoSize -Wrap
$failed = @($results | Where-Object Result -eq 'FAIL').Count
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$results | Export-Csv (Join-Path $LabPath "e2e-$stamp.csv") -NoTypeInformation -Encoding UTF8
if ($failed) { Write-Host "$failed check(s) failed." -ForegroundColor Red; exit 1 }
Write-Host "All $($results.Count) checks passed." -ForegroundColor Green
