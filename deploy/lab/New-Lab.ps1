#Requires -RunAsAdministrator
#Requires -Modules Hyper-V
<#
.SYNOPSIS
    Builds an isolated Hyper-V test lab for ServerGuard: DC1 (forest root + ServerGuard), DC2 (second DC + standby),
    CL1 (Windows 11 client + agent) on a private NAT network. Safe to re-run: every step skips what already exists.

.EXAMPLE
    .\New-Lab.ps1 -ServerIso D:\ISO\WS2022_eval.iso -ClientIso D:\ISO\Win11_Ent_eval.iso

.NOTES
    Nothing here touches the host's real network adapters or the company domain: the lab uses its own internal
    switch "SGLab" (10.50.0.0/24, NAT to the internet) and its own domain (lab.local by default).
    The lab administrator password is generated once and kept in <LabPath>\lab-secrets.json (outside the repo).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ServerIso,
    [string]$ClientIso,
    [string]$LabPath = 'E:\SGLab',
    [string]$Installer,
    [string]$DomainName = 'lab.local',
    [string]$NetBiosName = 'LAB',
    [ValidateSet('All', 'Vms', 'Domain', 'ServerGuard')][string]$Until = 'All'
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Switch = 'SGLab'; $NatName = 'SGLabNat'; $Prefix = '10.50.0'; $Gateway = "$Prefix.1"
$Vms = @(
    @{ Name = 'SG-DC1'; Ip = "$Prefix.10"; MemoryGB = 4; Os = 'server' },
    @{ Name = 'SG-DC2'; Ip = "$Prefix.11"; MemoryGB = 3; Os = 'server' },
    @{ Name = 'SG-CL1'; Ip = "$Prefix.20"; MemoryGB = 4; Os = 'client' }
)
if (-not $ClientIso) { $Vms = $Vms | Where-Object Os -ne 'client' }

function Step($text) { Write-Host "`n==> $text" -ForegroundColor Cyan }
function Info($text) { Write-Host "    $text" }

# ---------- secrets ----------
New-Item -ItemType Directory -Force $LabPath | Out-Null
$secretsFile = Join-Path $LabPath 'lab-secrets.json'
if (Test-Path $secretsFile) { $secrets = Get-Content $secretsFile -Raw | ConvertFrom-Json }
else {
    $chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789'.ToCharArray()
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $bytes = New-Object byte[] 16; $rng.GetBytes($bytes)
    $pw = 'Sg!' + (-join ($bytes | ForEach-Object { $chars[$_ % $chars.Length] })) + '9a'
    $secrets = [pscustomobject]@{ AdminPassword = $pw; DomainName = $DomainName; NetBiosName = $NetBiosName }
    $secrets | ConvertTo-Json | Set-Content $secretsFile -Encoding UTF8
    Info "Generated lab admin password -> $secretsFile"
}
$securePw = ConvertTo-SecureString $secrets.AdminPassword -AsPlainText -Force
$localCred = New-Object pscredential('Administrator', $securePw)
$clientLocalCred = New-Object pscredential('labadmin', $securePw)
$domainCred = New-Object pscredential("$NetBiosName\Administrator", $securePw)

# ---------- network ----------
Step 'Network (internal switch + NAT)'
if (-not (Get-VMSwitch -Name $Switch -ErrorAction SilentlyContinue)) {
    New-VMSwitch -Name $Switch -SwitchType Internal | Out-Null
    Info "Created switch $Switch"
}
$hostNic = Get-NetAdapter | Where-Object { $_.Name -eq "vEthernet ($Switch)" }
if (-not (Get-NetIPAddress -InterfaceIndex $hostNic.ifIndex -IPAddress $Gateway -ErrorAction SilentlyContinue)) {
    New-NetIPAddress -InterfaceIndex $hostNic.ifIndex -IPAddress $Gateway -PrefixLength 24 | Out-Null
}
if (-not (Get-NetNat -Name $NatName -ErrorAction SilentlyContinue)) {
    New-NetNat -Name $NatName -InternalIPInterfaceAddressPrefix "$Prefix.0/24" | Out-Null
    Info "Created NAT $NatName"
}

# ---------- base images ----------
function Get-ImageIndex([string]$wim, [string[]]$preferred) {
    $images = Get-WindowsImage -ImagePath $wim
    foreach ($p in $preferred) {
        $hit = $images | Where-Object { $_.ImageName -like $p } | Select-Object -First 1
        if ($hit) { return $hit }
    }
    throw "No matching edition in $wim. Found: $(($images | ForEach-Object ImageName) -join ', ')"
}

function New-BaseDisk([string]$iso, [string]$path, [string[]]$editions) {
    if (Test-Path $path) { Info "Base disk exists: $path"; return }
    $mount = Mount-DiskImage -ImagePath (Resolve-Path $iso) -PassThru
    try {
        $letter = ($mount | Get-Volume).DriveLetter
        $wim = "${letter}:\sources\install.wim"
        if (-not (Test-Path $wim)) { $wim = "${letter}:\sources\install.esd" }
        $image = Get-ImageIndex $wim $editions
        Info "Applying '$($image.ImageName)' to $path (10-20 minutes)"
        $vhd = New-VHD -Path $path -SizeBytes 80GB -Dynamic
        $disk = Mount-VHD -Path $path -Passthru | Get-Disk
        try {
            Initialize-Disk -Number $disk.Number -PartitionStyle GPT
            $efi = New-Partition -DiskNumber $disk.Number -Size 260MB -GptType '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}'
            Format-Volume -Partition $efi -FileSystem FAT32 -NewFileSystemLabel System -Confirm:$false | Out-Null
            New-Partition -DiskNumber $disk.Number -Size 16MB -GptType '{e3c9e316-0b5c-4db8-817d-f92df00215ae}' | Out-Null
            $os = New-Partition -DiskNumber $disk.Number -UseMaximumSize
            Format-Volume -Partition $os -FileSystem NTFS -NewFileSystemLabel Windows -Confirm:$false | Out-Null
            $efi | Add-PartitionAccessPath -AssignDriveLetter; $os | Add-PartitionAccessPath -AssignDriveLetter
            $efiLetter = (Get-Partition -DiskNumber $disk.Number -PartitionNumber $efi.PartitionNumber).DriveLetter
            $osLetter = (Get-Partition -DiskNumber $disk.Number -PartitionNumber $os.PartitionNumber).DriveLetter
            Expand-WindowsImage -ImagePath $wim -Index $image.ImageIndex -ApplyPath "${osLetter}:\" | Out-Null
            & bcdboot "${osLetter}:\Windows" /s "${efiLetter}:" /f UEFI | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "bcdboot failed ($LASTEXITCODE)" }
        }
        finally { Dismount-VHD -Path $path }
    }
    finally { Dismount-DiskImage -ImagePath (Resolve-Path $iso) | Out-Null }
}

function Get-Unattend([string]$name, [string]$os) {
    $pw = [Security.SecurityElement]::Escape($secrets.AdminPassword)
    $accounts = if ($os -eq 'client') {
        "<UserAccounts><LocalAccounts><LocalAccount wcm:action=`"add`"><Name>labadmin</Name><Group>Administrators</Group><Password><Value>$pw</Value><PlainText>true</PlainText></Password></LocalAccount></LocalAccounts></UserAccounts>"
    } else {
        "<UserAccounts><AdministratorPassword><Value>$pw</Value><PlainText>true</PlainText></AdministratorPassword></UserAccounts>"
    }
    @"
<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <ComputerName>$name</ComputerName>
      <TimeZone>Egypt Standard Time</TimeZone>
    </component>
  </settings>
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-International-Core" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <InputLocale>en-US</InputLocale><SystemLocale>en-US</SystemLocale><UILanguage>en-US</UILanguage><UserLocale>en-US</UserLocale>
    </component>
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <OOBE><HideEULAPage>true</HideEULAPage><HideOnlineAccountScreens>true</HideOnlineAccountScreens><HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE><ProtectYourPC>3</ProtectYourPC><SkipMachineOOBE>true</SkipMachineOOBE><SkipUserOOBE>true</SkipUserOOBE></OOBE>
      $accounts
    </component>
  </settings>
</unattend>
"@
}

# ---------- VMs ----------
Step 'Base disks'
$serverBase = Join-Path $LabPath 'base-server.vhdx'
New-BaseDisk $ServerIso $serverBase @('*Standard*Desktop Experience*', '*Datacenter*Desktop Experience*', '*Standard*', '*Datacenter*')
if ($ClientIso) {
    $clientBase = Join-Path $LabPath 'base-client.vhdx'
    New-BaseDisk $ClientIso $clientBase @('*Enterprise', '*Enterprise*', '*Pro')
}

Step 'Virtual machines'
foreach ($vm in $Vms) {
    if (Get-VM -Name $vm.Name -ErrorAction SilentlyContinue) { Info "$($vm.Name) exists"; continue }
    $disk = Join-Path $LabPath "$($vm.Name).vhdx"
    $parent = if ($vm.Os -eq 'client') { $clientBase } else { $serverBase }
    New-VHD -Path $disk -ParentPath $parent -Differencing | Out-Null
    $mounted = Mount-VHD -Path $disk -Passthru | Get-Disk | Get-Partition | Where-Object { $_.Type -eq 'Basic' -and $_.Size -gt 10GB }
    try {
        if (-not $mounted.DriveLetter) { $mounted | Add-PartitionAccessPath -AssignDriveLetter; $mounted = Get-Partition -DiskNumber $mounted.DiskNumber -PartitionNumber $mounted.PartitionNumber }
        $panther = "$($mounted.DriveLetter):\Windows\Panther"
        New-Item -ItemType Directory -Force $panther | Out-Null
        Get-Unattend $vm.Name $vm.Os | Set-Content "$panther\unattend.xml" -Encoding UTF8
    }
    finally { Dismount-VHD -Path $disk }

    New-VM -Name $vm.Name -Generation 2 -MemoryStartupBytes ($vm.MemoryGB * 1GB) -VHDPath $disk -SwitchName $Switch -Path $LabPath | Out-Null
    Set-VMProcessor -VMName $vm.Name -Count 2
    Set-VMMemory -VMName $vm.Name -DynamicMemoryEnabled $false
    Set-VM -Name $vm.Name -AutomaticCheckpointsEnabled $false -CheckpointType Standard
    if ($vm.Os -eq 'client') {
        Set-VMKeyProtector -VMName $vm.Name -NewLocalKeyProtector
        Enable-VMTPM -VMName $vm.Name
    }
    Start-VM -Name $vm.Name
    Info "Started $($vm.Name)"
}
if ($Until -eq 'Vms') { return }

function Wait-Guest([string]$name, [pscredential]$cred, [int]$minutes = 30) {
    $deadline = (Get-Date).AddMinutes($minutes)
    while ((Get-Date) -lt $deadline) {
        try { Invoke-Command -VMName $name -Credential $cred -ScriptBlock { $true } -ErrorAction Stop | Out-Null; return }
        catch { Start-Sleep -Seconds 15 }
    }
    throw "$name did not answer PowerShell Direct within $minutes minutes."
}

function Set-GuestNetwork([string]$name, [pscredential]$cred, [string]$ip, [string]$dns) {
    Invoke-Command -VMName $name -Credential $cred -ArgumentList $ip, $dns, $Gateway -ScriptBlock {
        param($ip, $dns, $gw)
        $nic = Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object -First 1
        if (-not (Get-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress $ip -ErrorAction SilentlyContinue)) {
            Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false
            New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress $ip -PrefixLength 24 -DefaultGateway $gw | Out-Null
        }
        Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses $dns
        Set-NetFirewallRule -DisplayGroup 'File and Printer Sharing' -Enabled True -ErrorAction SilentlyContinue
    }
}

function Test-Domain([string]$name) {
    try { return [bool](Invoke-Command -VMName $name -Credential $domainCred -ScriptBlock { (Get-ADDomain).DNSRoot } -ErrorAction Stop) }
    catch { return $false }
}

# ---------- domain ----------
Step 'DC1: forest'
if (Test-Domain 'SG-DC1') { Info 'Forest already exists' }
else {
    Wait-Guest 'SG-DC1' $localCred
    Set-GuestNetwork 'SG-DC1' $localCred "$Prefix.10" '127.0.0.1'
    Invoke-Command -VMName 'SG-DC1' -Credential $localCred -ArgumentList $DomainName, $NetBiosName, $securePw -ScriptBlock {
        param($domain, $netbios, $pw)
        Install-WindowsFeature AD-Domain-Services, DNS -IncludeManagementTools | Out-Null
        Import-Module ADDSDeployment
        Install-ADDSForest -DomainName $domain -DomainNetbiosName $netbios -SafeModeAdministratorPassword $pw -InstallDns -Force -NoRebootOnCompletion:$false -WarningAction SilentlyContinue | Out-Null
    }
    Info 'Promoting; waiting for the reboot and AD Web Services'
    Start-Sleep -Seconds 60
    $deadline = (Get-Date).AddMinutes(30)
    while (-not (Test-Domain 'SG-DC1')) { if ((Get-Date) -gt $deadline) { throw 'DC1 did not come back as a domain controller.' }; Start-Sleep -Seconds 20 }
    Invoke-Command -VMName 'SG-DC1' -Credential $domainCred -ScriptBlock { Add-DnsServerForwarder -IPAddress 1.1.1.1, 8.8.8.8 -ErrorAction SilentlyContinue }
}

function Join-Guest([string]$name, [pscredential]$cred, [string]$ip) {
    $joined = $false
    try { $joined = Invoke-Command -VMName $name -Credential $domainCred -ScriptBlock { (Get-CimInstance Win32_ComputerSystem).PartOfDomain } -ErrorAction Stop } catch { }
    if ($joined) { Info "$name already joined"; return }
    Wait-Guest $name $cred
    Set-GuestNetwork $name $cred $ip "$Prefix.10"
    Invoke-Command -VMName $name -Credential $cred -ArgumentList $DomainName, $domainCred -ScriptBlock {
        param($domain, $dc) Add-Computer -DomainName $domain -Credential $dc -Force -Restart
    }
    Start-Sleep -Seconds 45
    Wait-Guest $name $domainCred
    Info "$name joined $DomainName"
}

Step 'DC2: join + second domain controller'
Join-Guest 'SG-DC2' $localCred "$Prefix.11"
$isDc = Invoke-Command -VMName 'SG-DC2' -Credential $domainCred -ScriptBlock { (Get-CimInstance Win32_ComputerSystem).DomainRole -ge 4 }
if (-not $isDc) {
    Invoke-Command -VMName 'SG-DC2' -Credential $domainCred -ArgumentList $DomainName, $domainCred, $securePw -ScriptBlock {
        param($domain, $dc, $pw)
        Install-WindowsFeature AD-Domain-Services, DNS -IncludeManagementTools | Out-Null
        Import-Module ADDSDeployment
        Install-ADDSDomainController -DomainName $domain -Credential $dc -SafeModeAdministratorPassword $pw -InstallDns -Force -NoRebootOnCompletion:$false -WarningAction SilentlyContinue | Out-Null
    }
    Start-Sleep -Seconds 60
    Wait-Guest 'SG-DC2' $domainCred 30
    Info 'DC2 promoted'
}

if ($ClientIso) {
    Step 'CL1: join'
    Join-Guest 'SG-CL1' $clientLocalCred "$Prefix.20"
}
if ($Until -eq 'Domain') { return }

# ---------- ServerGuard ----------
Step 'ServerGuard on DC1 and DC2'
if (-not $Installer) {
    $Installer = Get-ChildItem (Join-Path $PSScriptRoot '..\..\artifacts') -Filter 'ServerGuard-Setup-*.exe' |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1 -ExpandProperty FullName
}
if (-not $Installer -or -not (Test-Path $Installer)) { throw 'No installer found. Build it with deploy\Build-Package.ps1 or pass -Installer.' }
Info "Installer: $Installer"
foreach ($name in 'SG-DC1', 'SG-DC2') {
    $session = New-PSSession -VMName $name -Credential $domainCred
    try {
        Invoke-Command -Session $session -ScriptBlock { New-Item -ItemType Directory -Force C:\SGLab | Out-Null }
        Copy-Item -ToSession $session -Path $Installer -Destination 'C:\SGLab\ServerGuard-Setup.exe' -Force
        Invoke-Command -Session $session -ArgumentList $NetBiosName -ScriptBlock {
            param($netbios)
            $p = Start-Process 'C:\SGLab\ServerGuard-Setup.exe' -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/PORT=8443', "`"/SUPERADMINS=$netbios\Domain Admins`"" -Wait -PassThru
            if ($p.ExitCode -ne 0) { throw "Setup exit code $($p.ExitCode)" }
            $svc = Get-Service ServerGuard -ErrorAction Stop
            if ($svc.Status -ne 'Running') { Start-Service ServerGuard }
        }
        Info "${name}: ServerGuard installed"
    }
    finally { Remove-PSSession $session }
}

Write-Host "`nLab ready." -ForegroundColor Green
Write-Host "  Dashboard (from the host): https://$Prefix.10:8443  (user $NetBiosName\Administrator, password in $secretsFile)"
Write-Host "  Run the end-to-end checks: .\Test-Lab.ps1 -LabPath $LabPath"
