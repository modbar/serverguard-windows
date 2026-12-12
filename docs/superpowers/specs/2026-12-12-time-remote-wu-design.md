# Time sync, remote support, and blocking Windows Update: design

The user approved this design in chat on 2026-12-12, and added the Windows Update request at the same time.

## Why
The IT team supports 200+ PCs across branches and needs three things:
1. **One correct clock everywhere.** Wrong time breaks Kerberos (5-minute limit), logs and file timestamps.
2. **Reaching a user's PC to fix a problem** without walking over to it.
3. **Stopping Windows Update completely** on chosen PCs, so updates don't break line-of-business software or eat branch bandwidth.

## Goals
- **Time:**
  - The admin picks the NTP source used by the PDC emulator and the time zone for all PCs, in one place.
  - The admin sees each PC's clock offset and time zone.
  - The admin can resync one PC or all of them.
- **Remote support:**
  - One button sets up domain PCs so the IT group can either:
    - offer Remote Assistance (sees the user's screen; the user accepts first), or
    - connect with Remote Desktop.
  - Both actions are available from the Devices page and from a helpdesk ticket.
- **Windows Update block:** a ready-made GPO template that stops Windows Update completely on the PCs it is linked to. Defender keeps getting its definitions.

## Non-goals
- No custom remote-control protocol or agent-based screen streaming. We use only what is built into Windows.
- No Quick Assist (it needs internet and Microsoft accounts).
- No WSUS server.

## Anti-goals
- Never change the time source on the domain controllers other than the PDC. They must keep following the domain hierarchy.
- Never stop Defender definition updates.
- Remote Assistance must always ask the user first.

## Approaches considered
- **Remote support:**
  - Remote Assistance + RDP (chosen): built in, works through policy, and the user approves before anyone sees their screen.
  - RDP shadow: needs local admin rights, or per-PC changes to the listener permissions.
  - Third-party tools: rejected, extra software and licences.
- **Time zone:**
  - The agent enforces it (chosen). There is no Administrative Template setting for the time zone.
  - A GPP registry item for TimeZoneKeyName was rejected: Windows does not apply it reliably without tzutil.
- **Client time source:**
  - The agent forces domain-hierarchy sync (chosen): `w32tm /config /syncfromflags:domhier /update` then `/resync`.
  - A GPO with Type=NT5DS was rejected: it would also land on the PDC and break it, unless DCs are excluded. The cmdlets can't create deny permissions for that.
- **Windows Update block:**
  - A new entry in the existing GPO template library (chosen). It also gets the "this policy reaches nothing" warnings.
  - Agent-side service disabling was rejected: Windows Update Medic re-enables the service.

## Design

### 1. Time: new module `ServerGuard.TimeSync`
- **Settings** in `timesync/settings.json`:
  - `NtpServers` (default `time.windows.com,0x9`)
  - `TimeZoneId` (Windows ID, validated with `TimeZoneInfo.FindSystemTimeZoneById`; null = don't enforce)
  - `MaxOffsetSeconds` for warnings (default 120)
- **Apply PDC:**
  - Find the PDC emulator (`Get-ADDomain`).
  - Run `w32tm /config /manualpeerlist:"<list>" /syncfromflags:manual /reliable:yes /update`, then `w32tm /resync /rediscover`.
  - Locally if this host is the PDC, otherwise through `Invoke-Command`.
  - The peer list is validated: host names or IPs, optional `,0x1` to `,0x9` flags, at most 5 entries.
- **Agent report:** the agent adds:
  - `ClockUtc`: the agent's UtcNow when the report is built.
  - `TimeZoneId`.
  - `TimeSource`: from `w32tm /query /source`, refreshed with the 15-minute status.
  - The server stores offset = ClockUtc minus receive time.
- **Time zone policy:** `ReportResponse` gets an optional `TimeZoneId`. If it differs, the agent runs `tzutil /s "<id>"` (validated against the local `TimeZoneInfo`).
- **New fixed agent command `time-resync`:** runs `w32tm /config /syncfromflags:domhier /update`, then `w32tm /resync /force`.
- **UI:** new page "Time & date", needs ManageDomain.
  - Settings card (NTP servers, time zone picker, Apply to PDC button).
  - Table of PCs: offset, zone, source, and a warning chip when the offset is over the limit or the zone is wrong.
  - "Resync" button per row and "Resync all".
- **Audit:** `timesync.settings`, `timesync.pdc`, `timesync.resync`.

### 2. Remote support: new module `ServerGuard.RemoteSupport`
- **GPO** "ServerGuard Remote Support", linked to the domain root. The admin picks the IT group (default: the group the helpdesk role maps to). Registry policy:
  - Terminal Services: `fDenyTSConnections`=0, `UserAuthentication`=1 (NLA).
  - Offer Remote Assistance: `fAllowUnsolicited`=1, `fAllowUnsolicitedFullControl`=1. The `RAUnsolicit` key lists the group as a value.
  - Firewall rules, through the policy FirewallRules key, open only to the domain profile:
    - RDP: TCP 3389.
    - Remote Assistance: msra.exe, raserver.exe, TCP 135 for DCOM.
- **GPP Groups** (Machine Preferences, Groups.xml): adds the IT group to the local "Remote Desktop Users" (S-1-5-32-555). Deployed with the same SYSVOL pattern as PrinterService / PortalShortcutService.
- **Workstations only for the group change:** the Groups.xml item carries GPP item-level targeting `FilterWmi` (`Win32_OperatingSystem WHERE ProductType=1`). On a DC the local group is the domain-wide BUILTIN group and must never be touched. The registry part (RDP/RA allowed + firewall) also reaching servers is harmless and often wanted.
- **UI:**
  - A Remote support card on the Helpdesk page: status, group picker, Deploy and Remove.
  - On the Devices page and in the ticket:
    - "View screen & help": copies `msra /offerra <PC>` and explains to run it.
    - "Remote Desktop": the existing .rdp download, reused through a new `/api/devices/{name}/rdp`.
- **Audit:** `remote-support.deploy`, `remote-support.remove`.

### 3. Windows Update block: GPO template `windows-update-block` (computer scope, category maintenance)
Under `HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate`:
- `DisableWindowsUpdateAccess`=1
- `SetDisableUXWUAccess`=1
- `DoNotConnectToWindowsUpdateInternetLocations`=1
- `ExcludeWUDriversInQualityUpdate`=1
- `WUServer`="http://127.0.0.1:8531"
- `WUStatusServer`="http://127.0.0.1:8531"
- `AU`: `NoAutoUpdate`=1, `UseWUServer`=1

Under Defender:
- `Windows Defender\Signature Updates` `FallbackOrder`="MMPC", so definitions come straight from Microsoft's malware center.

In the UI:
- The dialog warns that this conflicts with the "Automatic Windows Update" template.
- The Updates page shows that blocked PCs will report as stale.
- Undo = unlink or delete the GPO; the policy values are removed at the next refresh.

## Constraints
- **Agent:** it changes, so INSTALL.md tells the admin to redeploy it. Older agents simply don't report time data; the UI shows "—".
- **Agent commands:** they stay fixed verbs with validated arguments.
- **Build and tests:** all registry values and XML are produced by pure, unit-tested functions.

## Left to the builder
- Exact page layout and i18n wording (Arabic + English).
- The firewall rule strings.
- The exact GPP Groups.xml attributes (copy the shape Windows' own GPMC writes).
