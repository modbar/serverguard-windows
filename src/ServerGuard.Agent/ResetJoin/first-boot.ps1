# ServerGuard reset and join: first boot after the reset. Run by SetupComplete.cmd as SYSTEM before anyone signs in,
# or by the agent's "retry join" command with -JoinOnly. Reads first-boot.json next to this script.
# Order: Wi-Fi -> network -> AnyDesk -> ZeroTier -> ServerGuard agent -> domain join -> clean up -> restart.
param([switch]$JoinOnly)

$ErrorActionPreference = 'Stop'
$kit = Split-Path -Parent $MyInvocation.MyCommand.Path
$log = Join-Path $env:WINDIR 'Temp\ServerGuard-first-boot.log'

function Write-Log([string]$message) {
    Add-Content -LiteralPath $log -Value ('{0:s} {1}' -f (Get-Date), $message) -Encoding UTF8
}

function Invoke-Step([string]$name, [scriptblock]$body) {
    for ($i = 1; $i -le 3; $i++) {
        try { & $body; Write-Log "${name}: ok"; return $true }
        catch {
            Write-Log "${name}: try $i failed: $($_.Exception.Message)"
            if ($i -lt 3) { Start-Sleep -Seconds 60 }
        }
    }
    return $false
}

function ConvertTo-ArgLine([string[]]$list) {
    ($list | ForEach-Object { if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ } }) -join ' '
}

function Invoke-Exe([string]$exe, [string]$argLine, [int[]]$okCodes = @(0)) {
    $p = Start-Process -FilePath $exe -ArgumentList $argLine -Wait -PassThru -WindowStyle Hidden
    if ($okCodes -notcontains $p.ExitCode) { throw "$([IO.Path]::GetFileName($exe)) exited with code $($p.ExitCode)" }
}

$cfg = Get-Content -Raw -LiteralPath (Join-Path $kit 'first-boot.json') | ConvertFrom-Json
Write-Log "start (job $($cfg.JobId), join only: $JoinOnly)"

if (-not $JoinOnly) {
    # 1. Wi-Fi profiles of this PC from before the reset (none on wired PCs).
    Get-ChildItem -LiteralPath (Join-Path $kit 'wifi') -Filter '*.xml' -ErrorAction SilentlyContinue | ForEach-Object {
        & netsh.exe wlan add profile filename="$($_.FullName)" user=all | Out-Null
    }

    # 2. Wait for a network with a default gateway (up to 10 minutes).
    $deadline = (Get-Date).AddMinutes(10)
    while ((Get-Date) -lt $deadline) {
        if (Get-NetIPConfiguration -ErrorAction SilentlyContinue | Where-Object { $_.IPv4DefaultGateway -and $_.NetAdapter.Status -eq 'Up' }) { break }
        Start-Sleep -Seconds 10
    }
    Write-Log 'network: ready or timed out'

    # 3. AnyDesk first (a local install, no network needed; no unattended password: someone at the PC accepts each connection).
    if ($cfg.AnyDeskExe) {
        $anydesk = Join-Path $kit "installers\$($cfg.AnyDeskExe)"
        Invoke-Step 'AnyDesk install' { Invoke-Exe $anydesk $cfg.AnyDeskArgs } | Out-Null
    }

    # 4. ZeroTier: identity was restored by after-image.cmd, so the PC keeps its approved node ID.
    #    Nothing here may stop the script: the agent and the join below still run (the join then fails and can be retried).
    if ($cfg.ZeroTierMsi) {
        $msi = Join-Path $kit "installers\$($cfg.ZeroTierMsi)"
        Invoke-Step 'ZeroTier install' { Invoke-Exe (Join-Path $env:WINDIR 'System32\msiexec.exe') ('/i "' + $msi + '" /qn /norestart') @(0, 3010) } | Out-Null
        $cli = Join-Path $env:ProgramData 'ZeroTier\One\zerotier-one_x64.exe'
        for ($i = 0; $i -lt 24 -and -not (Test-Path -LiteralPath $cli); $i++) { Start-Sleep -Seconds 5 }
        if (Test-Path -LiteralPath $cli) {
            Invoke-Step 'ZeroTier join' {
                & $cli -q join $cfg.ZeroTierNetworkId | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "zerotier join exited with code $LASTEXITCODE" }
            } | Out-Null
            $net = $null
            $deadline = (Get-Date).AddMinutes(60)
            do {
                try {
                    $net = (& $cli -q -j listnetworks | Out-String | ConvertFrom-Json) | Where-Object { $_.nwid -eq $cfg.ZeroTierNetworkId }
                    if ($net.status -eq 'OK' -and $net.assignedAddresses) { break }
                }
                catch { Write-Log "ZeroTier status not readable yet: $($_.Exception.Message)" }
                Start-Sleep -Seconds 20
            } while ((Get-Date) -lt $deadline)
            Write-Log "ZeroTier status: $($net.status) $($net.assignedAddresses -join ',')"
        }
        else { Write-Log 'ZeroTier: not installed, going on without it' }
    }

    # 5. The ServerGuard agent first: if the join fails, the server can still retry it.
    Invoke-Step 'agent install' { Invoke-Exe (Join-Path $kit 'ServerGuard.Agent.exe') (ConvertTo-ArgLine $cfg.AgentArgs) } | Out-Null
}

# 6. Domain join with the job's one-time token (the agent is already installed: --no-agent).
$joined = Invoke-Step 'domain join' { Invoke-Exe (Join-Path $kit 'ServerGuard.Join.exe') (ConvertTo-ArgLine $cfg.JoinArgs) }
if (-not $joined) {
    Write-Log 'domain join failed: the kit stays for "Retry join" on the device page'
    exit 1
}

# 6b. Fresh Windows from the server's image: the one licence key (MAK / volume key) for every PC. Never the key in the log.
if ($cfg.LicenceKey) {
    $slmgr = Join-Path $env:WINDIR 'System32\slmgr.vbs'
    $cscript = Join-Path $env:WINDIR 'System32\cscript.exe'
    $ok = Invoke-Step 'licence' {
        Invoke-Exe $cscript ('//nologo "' + $slmgr + '" /ipk ' + $cfg.LicenceKey)
        Invoke-Exe $cscript ('//nologo "' + $slmgr + '" /ato')
    }
    if ($ok) { Write-Log 'licence applied' } else { Write-Log 'licence not applied: activate this PC by hand (Settings > Activation)' }
}

# 7. Clean up: the setup account, the kit (token and keys) and ResetConfig.xml, then restart into the domain.
try { Disable-LocalUser -Name 'SGSetup' } catch { Write-Log "SGSetup: $($_.Exception.Message)" }
Remove-Item -LiteralPath (Join-Path $env:SystemDrive 'Recovery\OEM\ResetConfig.xml') -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath $kit -Recurse -Force -ErrorAction SilentlyContinue
Write-Log 'done: restarting'
& shutdown.exe /r /t 30 /c 'ServerGuard: joined to the domain, restarting.' | Out-Null
exit 0
