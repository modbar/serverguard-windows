<#
.SYNOPSIS
    Signs ServerGuard files (Authenticode, SHA-256, RFC 3161 timestamp) and checks each signature afterwards.
    Used by Build-Package.ps1 for the EXEs and scripts, and by Inno Setup for Setup.exe and its uninstaller.

.DESCRIPTION
    Pick ONE certificate source:
      -Thumbprint <hex>   A code-signing certificate in Cert:\CurrentUser\My or Cert:\LocalMachine\My
                          (OV/EV certificate on a USB token or HSM, or one issued by your domain's AD CS).
                          A 3-day .pfx from ServerGuard's own signing authority (Code signing page) works with -PfxPath.
      -PfxPath <file>     A .pfx file. Password from $env:SG_SIGN_PFX_PASSWORD (asked for when not set).
      -TrustedSigningMetadata <metadata.json> -TrustedSigningDlib <Azure.CodeSigning.Dlib.dll>
                          Microsoft's cloud signing (Azure Artifact Signing, formerly Trusted Signing). Needs signtool.exe
                          from the Windows SDK and an Azure sign-in (az login, or the environment variables of a service principal).

    The timestamp keeps signatures valid after the certificate expires.

.EXAMPLE
    .\Sign-ServerGuard.ps1 -Thumbprint 0123...ABCD -Files .\ServerGuard.exe
#>
[CmdletBinding(DefaultParameterSetName = 'Thumbprint')]
param(
    [Parameter(Mandatory, Position = 0, ValueFromRemainingArguments)][string[]]$Files,
    [Parameter(Mandatory, ParameterSetName = 'Thumbprint')][string]$Thumbprint,
    [Parameter(Mandatory, ParameterSetName = 'Pfx')][string]$PfxPath,
    [Parameter(Mandatory, ParameterSetName = 'Cloud')][string]$TrustedSigningMetadata,
    [Parameter(Mandatory, ParameterSetName = 'Cloud')][string]$TrustedSigningDlib,
    [string]$TimestampUrl = 'http://timestamp.digicert.com'
)

$ErrorActionPreference = 'Stop'

function Find-SignTool {
    $kits = "${env:ProgramFiles(x86)}\Windows Kits\10\bin"
    $found = Get-ChildItem $kits -Filter signtool.exe -Recurse -ErrorAction SilentlyContinue |
        Where-Object { $_.DirectoryName -match '\\x64$' } | Sort-Object FullName -Descending | Select-Object -First 1
    if (-not $found) { throw "signtool.exe not found under $kits. Install the Windows SDK (Signing Tools for Desktop Apps)." }
    $found.FullName
}

function Get-SigningCertificate {
    switch ($PSCmdlet.ParameterSetName) {
        'Thumbprint' {
            $t = ($Thumbprint -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
            $cert = Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My | Where-Object Thumbprint -eq $t | Select-Object -First 1
            if (-not $cert) { throw "No certificate with thumbprint $t in CurrentUser\My or LocalMachine\My." }
            $cert
        }
        'Pfx' {
            $password = if ($env:SG_SIGN_PFX_PASSWORD) { ConvertTo-SecureString $env:SG_SIGN_PFX_PASSWORD -AsPlainText -Force }
                        else { Read-Host -AsSecureString "Password for $PfxPath" }
            # The X509Certificate2 constructor works in Windows PowerShell 5.1 too (its Get-PfxCertificate has no -Password).
            New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(
                (Resolve-Path -LiteralPath $PfxPath).Path, $password)
        }
    }
}

$cert = $null
if ($PSCmdlet.ParameterSetName -ne 'Cloud') {
    $cert = Get-SigningCertificate
    if (-not $cert.HasPrivateKey) { throw "The certificate $($cert.Subject) has no private key on this machine." }
    $eku = $cert.EnhancedKeyUsageList.ObjectId
    if ($eku -and '1.3.6.1.5.5.7.3.3' -notin $eku) { throw "The certificate $($cert.Subject) is not a code-signing certificate." }
    if ($cert.NotAfter -lt (Get-Date)) { throw "The certificate $($cert.Subject) expired on $($cert.NotAfter)." }
    # Short-lived certificates (ServerGuard signing authority, 3 days) end soon by design; only long ones need the reminder.
    if (($cert.NotAfter - $cert.NotBefore).TotalDays -gt 30 -and $cert.NotAfter -lt (Get-Date).AddDays(30)) { Write-Warning "The signing certificate expires on $($cert.NotAfter): renew it soon." }
}

foreach ($file in $Files) {
    $path = (Resolve-Path -LiteralPath $file).Path
    # Antivirus may hold a freshly written EXE for a moment, and timestamp servers fail now and then: retry.
    for ($attempt = 1; ; $attempt++) {
        try {
            if ($cert) {
                $r = Set-AuthenticodeSignature -LiteralPath $path -Certificate $cert -HashAlgorithm SHA256 -TimestampServer $TimestampUrl -IncludeChain NotRoot
                if ($r.Status -ne 'Valid') { throw "$($r.Status): $($r.StatusMessage)" }
            } else {
                $signtool = Find-SignTool
                & $signtool sign /v /fd SHA256 /tr $TimestampUrl /td SHA256 /dlib $TrustedSigningDlib /dmdf $TrustedSigningMetadata $path | Out-Host
                if ($LASTEXITCODE -ne 0) { throw "signtool exit $LASTEXITCODE" }
            }
            break
        } catch {
            if ($attempt -ge 4) { throw "Signing $path failed: $_" }
            Write-Host "    signing $([IO.Path]::GetFileName($path)) failed ($_), retrying ($attempt)..."
            Start-Sleep -Seconds (5 * $attempt)
        }
    }
    $s = Get-AuthenticodeSignature -LiteralPath $path
    if ($s.Status -ne 'Valid') { throw "Signature check failed for ${path}: $($s.Status) $($s.StatusMessage)" }
    if (-not $s.TimeStamperCertificate) { throw "No timestamp on ${path}: the signature would stop being valid when the certificate expires." }
    Write-Host ("    signed {0}  ({1})" -f [IO.Path]::GetFileName($path), $s.SignerCertificate.GetNameInfo('SimpleName', $false))
}
