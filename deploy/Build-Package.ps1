<#
.SYNOPSIS
    Builds the ServerGuard deployment packages:
      artifacts\ServerGuard-Setup-<version>.exe   (installer wizard, needs Inno Setup 6 on the build machine)
      artifacts\ServerGuard-<version>-win-x64.zip  (manual install with Install-ServerGuard.ps1)
    Self-contained: the target server does NOT need .NET or Node installed.

    Code signing (removes the SmartScreen "unknown publisher" warning; see deploy\Sign-ServerGuard.ps1):
      -SignThumbprint <hex>     certificate in the Windows certificate store (USB token / HSM / AD CS)
      -SignPfx <file>           .pfx file; password from $env:SG_SIGN_PFX_PASSWORD (asked once when not set)
      -TrustedSigningMetadata <metadata.json> -TrustedSigningDlib <dll>   Azure Artifact Signing (Trusted Signing)
      -RequireSigned            fail instead of building an unsigned package
    ServerGuard.exe, the agent, the join tool, the install scripts, Setup.exe and its uninstaller are signed and checked.
#>
[CmdletBinding()]
param(
    [switch]$SkipTests,
    [string]$SignThumbprint,
    [string]$SignPfx,
    [string]$TrustedSigningMetadata,
    [string]$TrustedSigningDlib,
    [string]$TimestampUrl = 'http://timestamp.digicert.com',
    [switch]$RequireSigned
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$artifacts = Join-Path $root 'artifacts'
$staging = Join-Path $artifacts 'staging'
[xml]$props = Get-Content (Join-Path $root 'Directory.Build.props')
$version = $props.Project.PropertyGroup.Version
$zip = Join-Path $artifacts "ServerGuard-$version-win-x64.zip"

# ---- code signing
$signScript = Join-Path $PSScriptRoot 'Sign-ServerGuard.ps1'
$signArgs = @{ TimestampUrl = $TimestampUrl }
$innoSignArgs = $null
$Q = '$q'   # Inno Setup's quote placeholder inside a SignTool command
$sources = @($SignThumbprint, $SignPfx, $TrustedSigningMetadata | Where-Object { $_ })
if ($sources.Count -gt 1) { throw 'Choose one signing source: -SignThumbprint, -SignPfx or -TrustedSigningMetadata.' }
$pfxPasswordSet = $false
if ($SignThumbprint) {
    $signArgs.Thumbprint = $SignThumbprint
    $innoSignArgs = "-Thumbprint $SignThumbprint"
} elseif ($SignPfx) {
    $SignPfx = (Resolve-Path -LiteralPath $SignPfx).Path
    $signArgs.PfxPath = $SignPfx
    $innoSignArgs = "-PfxPath $Q$SignPfx$Q"
    if (-not $env:SG_SIGN_PFX_PASSWORD) {
        # Asked once here: Inno Setup signs without a console, so it reads the password from the environment.
        $secure = Read-Host -AsSecureString "Password for $SignPfx"
        $env:SG_SIGN_PFX_PASSWORD = [Runtime.InteropServices.Marshal]::PtrToStringUni([Runtime.InteropServices.Marshal]::SecureStringToGlobalAllocUnicode($secure))
        $pfxPasswordSet = $true
    }
} elseif ($TrustedSigningMetadata) {
    if (-not $TrustedSigningDlib) { throw '-TrustedSigningMetadata needs -TrustedSigningDlib (Azure.CodeSigning.Dlib.dll).' }
    $signArgs.TrustedSigningMetadata = (Resolve-Path -LiteralPath $TrustedSigningMetadata).Path
    $signArgs.TrustedSigningDlib = (Resolve-Path -LiteralPath $TrustedSigningDlib).Path
    $innoSignArgs = "-TrustedSigningMetadata $Q$($signArgs.TrustedSigningMetadata)$Q -TrustedSigningDlib $Q$($signArgs.TrustedSigningDlib)$Q"
} elseif ($RequireSigned) {
    throw '-RequireSigned: give -SignThumbprint, -SignPfx or -TrustedSigningMetadata.'
}
$signing = [bool]$innoSignArgs

function Invoke-Sign([string]$what, [string[]]$paths) {
    if (-not $signing) { return }
    Write-Host "==> Sign $what" -ForegroundColor Cyan
    & $signScript -Files $paths @signArgs
}

function Invoke-Checked([string]$what, [scriptblock]$cmd) {
    Write-Host "==> $what" -ForegroundColor Cyan
    & $cmd
    if ($LASTEXITCODE -ne 0) { throw "$what failed (exit $LASTEXITCODE)." }
}

Push-Location $root
try {
    if (Test-Path $staging) { Remove-Item -Recurse -Force $staging }
    New-Item -ItemType Directory -Force -Path $staging | Out-Null

    # node is called directly: the '&' in this repo's folder name breaks npm's .cmd shims.
    Push-Location (Join-Path $root 'web')
    try {
        if (-not (Test-Path 'node_modules')) { Invoke-Checked 'npm ci' { npm ci } }
        Invoke-Checked 'Type-check dashboard' { node node_modules/typescript/bin/tsc -b }
        Invoke-Checked 'Build dashboard' { node node_modules/vite/bin/vite.js build }
    } finally { Pop-Location }

    if (-not $SkipTests) { Invoke-Checked 'Run tests' { dotnet test ServerGuard.slnx -c Release } }

    Invoke-Checked 'Publish ServerGuard.exe (single-file, self-contained win-x64)' {
        dotnet publish src/ServerGuard.Api -c Release -r win-x64 --self-contained true `
            -p:PublishSingleFile=true -p:DebugType=None -p:GenerateDocumentationFile=false -o (Join-Path $staging 'app')
    }
    Invoke-Checked 'Publish ServerGuard.Agent.exe (endpoint agent, single-file)' {
        dotnet publish src/ServerGuard.Agent -c Release -r win-x64 --self-contained true `
            -p:PublishSingleFile=true -p:DebugType=None -o (Join-Path $staging 'app\agent')
    }
    Get-ChildItem (Join-Path $staging 'app\agent') -File | Where-Object { $_.Name -ne 'ServerGuard.Agent.exe' } | Remove-Item
    Invoke-Sign 'ServerGuard.Agent.exe' (Join-Path $staging 'app\agent\ServerGuard.Agent.exe')
    $agentVersion = & (Join-Path $staging 'app\agent\ServerGuard.Agent.exe') version
    if ($agentVersion -notmatch 'ServerGuard Agent') { throw "Published agent does not run: $agentVersion" }
    $agentSelfTest = & (Join-Path $staging 'app\agent\ServerGuard.Agent.exe') selftest
    if ($agentSelfTest -notmatch '^OK sqlite') { throw "Published agent cannot load SQLite (browser history): $agentSelfTest" }

    Invoke-Checked 'Publish ServerGuard.Join.exe (domain join tool, trimmed single-file)' {
        dotnet publish src/ServerGuard.Join -c Release -r win-x64 --self-contained true `
            -p:PublishSingleFile=true -p:DebugType=None -o (Join-Path $staging 'app\join')
    }
    Get-ChildItem (Join-Path $staging 'app\join') -File | Where-Object { $_.Name -ne 'ServerGuard.Join.exe' } | Remove-Item
    Invoke-Sign 'ServerGuard.Join.exe' (Join-Path $staging 'app\join\ServerGuard.Join.exe')
    $joinHelp = & (Join-Path $staging 'app\join\ServerGuard.Join.exe') help --quiet | Out-String
    if ($joinHelp -notmatch 'ServerGuard Domain Join') { throw "Published join tool does not run: $joinHelp" }

    # Not needed on the server: dev settings, IIS web.config, debug symbols.
    Get-ChildItem (Join-Path $staging 'app') -File |
        Where-Object { $_.Name -in 'appsettings.Development.json', 'web.config' -or $_.Extension -eq '.pdb' } |
        Remove-Item
    $unexpected = Get-ChildItem (Join-Path $staging 'app') -File |
        Where-Object { $_.Name -notmatch '^(ServerGuard\.exe|appsettings\.json|ServerGuard\.staticwebassets\.endpoints\.json)$' }
    if ($unexpected) { Write-Warning "Unexpected files next to ServerGuard.exe: $($unexpected.Name -join ', ')" }
    # Only the dashboard, the agent and the join tool may ship as folders (guards against dev data or secrets leaking into the package).
    $extraDirs = Get-ChildItem (Join-Path $staging 'app') -Directory | Where-Object { $_.Name -notin 'wwwroot', 'agent', 'join' }
    if ($extraDirs) { throw "Unexpected folders in the package: $($extraDirs.Name -join ', ')" }
    Invoke-Sign 'ServerGuard.exe' (Join-Path $staging 'app\ServerGuard.exe')

    # Smoke-test the published EXE itself: the embedded PowerShell engine must work (regression guard for
    # the built-in modules layout), and DPAPI must round-trip. Certificate/service checks are expected to
    # fail on the build machine, so only these lines are asserted.
    Write-Host '==> Verify published ServerGuard.exe (doctor)' -ForegroundColor Cyan
    $doctor = & (Join-Path $staging 'app\ServerGuard.exe') doctor 2>&1 | Out-String
    foreach ($check in 'PowerShell engine', 'Windows PowerShell bridge', 'DPAPI machine key') {
        if ($doctor -notmatch "\[ OK \] $check") {
            Write-Host $doctor
            throw "Published ServerGuard.exe failed the '$check' check."
        }
    }

    Copy-Item (Join-Path $PSScriptRoot 'Install-ServerGuard.ps1'), (Join-Path $PSScriptRoot 'Uninstall-ServerGuard.ps1'), `
        (Join-Path $PSScriptRoot 'INSTALL.md') -Destination $staging
    Invoke-Sign 'install scripts' (Join-Path $staging 'Install-ServerGuard.ps1'), (Join-Path $staging 'Uninstall-ServerGuard.ps1')

    Write-Host '==> Creating zip' -ForegroundColor Cyan
    # Antivirus briefly locks the EXE right after the doctor run executed it, so retry a few times.
    for ($attempt = 1; ; $attempt++) {
        try {
            if (Test-Path $zip) { Remove-Item $zip }
            Compress-Archive -Path (Join-Path $staging '*') -DestinationPath $zip -CompressionLevel Optimal -ErrorAction Stop
            break
        } catch {
            if ($attempt -ge 6) { throw }
            Write-Host "    file busy, retrying ($attempt)..."
            Start-Sleep -Seconds 5
        }
    }
    $hash = (Get-FileHash $zip -Algorithm SHA256).Hash
    Set-Content -Path "$zip.sha256" -Value "$hash  $(Split-Path -Leaf $zip)" -Encoding ASCII

    # ---- Setup.exe (Inno Setup 6)
    $iscc = @(
        "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
        "$env:ProgramFiles\Inno Setup 6\ISCC.exe",
        "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
    ) | Where-Object { Test-Path $_ } | Select-Object -First 1
    $setup = $null
    if ($iscc) {
        $isccArgs = @('/Q', "/DAppVersion=$version", "/DSourceDir=$staging", "/DOutputDir=$artifacts")
        if ($signing) {
            # Inno Setup signs Setup.exe and the uninstaller it embeds; $f is the file it signs.
            $tsa = "-TimestampUrl $Q$TimestampUrl$Q"
            $isccArgs += '/DSign=1', "/Ssg=powershell.exe -NoProfile -ExecutionPolicy Bypass -File $Q$signScript$Q $innoSignArgs $tsa `$f"
        }
        Invoke-Checked 'Build Setup.exe (Inno Setup)' {
            & $iscc @isccArgs (Join-Path $PSScriptRoot 'ServerGuard.iss')
        }
        $setup = Join-Path $artifacts "ServerGuard-Setup-$version.exe"
        if ($signing -and (Get-AuthenticodeSignature -LiteralPath $setup).Status -ne 'Valid') { throw "Setup.exe is not validly signed." }
        $setupHash = (Get-FileHash $setup -Algorithm SHA256).Hash
        Set-Content -Path "$setup.sha256" -Value "$setupHash  $(Split-Path -Leaf $setup)" -Encoding ASCII
    } else {
        Write-Warning 'Inno Setup 6 not found - Setup.exe skipped (zip package still built). Install: winget install JRSoftware.InnoSetup'
    }

    Write-Host ''
    if ($setup) {
        Write-Host "Setup   : $setup ($([math]::Round((Get-Item $setup).Length / 1MB, 1)) MB)" -ForegroundColor Green
        Write-Host "SHA256  : $setupHash"
    }
    Write-Host "Zip     : $zip ($([math]::Round((Get-Item $zip).Length / 1MB, 1)) MB)" -ForegroundColor Green
    Write-Host "SHA256  : $hash"
    if ($signing) {
        $signer = (Get-AuthenticodeSignature -LiteralPath (Join-Path $staging 'app\ServerGuard.exe')).SignerCertificate
        Write-Host "Signed  : $($signer.Subject) (thumbprint $($signer.Thumbprint), valid until $($signer.NotAfter.ToString('yyyy-MM-dd')))" -ForegroundColor Green
    } else {
        Write-Warning 'Not signed: Windows SmartScreen shows "unknown publisher" for Setup.exe. Sign with -SignThumbprint, -SignPfx or -TrustedSigningMetadata.'
    }
} finally {
    if ($pfxPasswordSet) { Remove-Item Env:SG_SIGN_PFX_PASSWORD -ErrorAction SilentlyContinue }
    Pop-Location
}
